"""FastAPI application: JSON API, server-rendered dashboard shell, exports."""

from __future__ import annotations

import asyncio
import csv
import io
import logging
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Generator, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import and_, case, delete, func, insert, or_, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload, selectinload

from .config import APP_VERSION, BASE_DIR, settings
from .db import get_meta, get_session_factory, init_db_retry, session_scope
from .ingest import FeedError, make_async_client, preview_feed
from .kev import sync_kev
from .models import (
    Feed,
    Item,
    ItemCVE,
    KevEntry,
    NotificationChannel,
    NotificationLog,
    Tag,
    item_tags,
    notification_channel_tags,
)
from .notify import (
    ChannelConfigError,
    backfill_cursor,
    deliver_channel,
    mask_config,
    pending_count,
    prepare_config,
)
from .schemas import (
    ChannelCreate,
    ChannelUpdate,
    FeedCreate,
    FeedUpdate,
    ItemTagsUpdate,
    PreviewRequest,
    TagBulkRequest,
)
from .security import UnsafeURLError, validate_feed_url
from .seeds import ensure_seeded
from .utils import as_utc, iso_z, normalize_tag, normalize_tags, parse_iso, utcnow

logger = logging.getLogger("vulnradar.api")
logging.basicConfig(
    level=getattr(logging, settings.log_level, logging.INFO),
    format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
)

STATIC_DIR = BASE_DIR / "app" / "static"
TEMPLATE_DIR = BASE_DIR / "app" / "templates"
SEVERITIES = {"critical", "high", "medium", "low", "info"}
KEV_LOCK = asyncio.Lock()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db_retry()
    with session_scope() as session:
        ensure_seeded(session)
    logger.info("VulnRadar %s siap", APP_VERSION)
    yield


app = FastAPI(
    title="VulnRadar",
    version=APP_VERSION,
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
        "form-action 'self'",
    )
    return response


def get_db() -> Generator[Session, None, None]:
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _csv_values(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    return [part.strip().lower() for part in raw.split(",") if part.strip()]


def _recent_clause(cutoff):
    return or_(
        Item.published_at >= cutoff,
        and_(Item.published_at.is_(None), Item.fetched_at >= cutoff),
    )


def _item_conditions(
    q: Optional[str],
    severities: List[str],
    feed_id: Optional[int],
    kev: Optional[bool],
    since_hours: int,
    tags: Optional[List[str]] = None,
) -> list:
    conditions = []
    if q:
        pattern = "%%%s%%" % _escape_like(q.strip()[:200])
        cve_subquery = select(ItemCVE.item_id).where(
            ItemCVE.cve_id.ilike(pattern, escape="\\")
        )
        conditions.append(
            or_(
                Item.title.ilike(pattern, escape="\\"),
                Item.summary.ilike(pattern, escape="\\"),
                Item.id.in_(cve_subquery),
                Item.tags.any(Tag.name.ilike(pattern, escape="\\")),
            )
        )
    valid = [sev for sev in severities if sev in SEVERITIES]
    if valid:
        conditions.append(Item.severity.in_(valid))
    if feed_id:
        conditions.append(Item.feed_id == feed_id)
    if kev is True:
        conditions.append(Item.is_kev.is_(True))
    elif kev is False:
        conditions.append(Item.is_kev.is_(False))
    if tags:
        wanted = [tag for tag in tags if tag]
        if wanted:
            conditions.append(Item.tags.any(Tag.name.in_(wanted)))
    if since_hours > 0:
        conditions.append(_recent_clause(utcnow() - timedelta(hours=since_hours)))
    return conditions


def _item_payload(item: Item) -> dict:
    return {
        "id": item.id,
        "title": item.title,
        "link": item.link,
        "summary": item.summary,
        "author": item.author,
        "published_at": iso_z(item.published_at),
        "fetched_at": iso_z(item.fetched_at),
        "severity": item.severity,
        "cvss_score": item.cvss_score,
        "is_kev": item.is_kev,
        "cves": sorted({cve.cve_id for cve in item.cves}),
        "tags": [tag.name for tag in item.tags],
        "feed": {
            "id": item.feed.id,
            "name": item.feed.name,
            "category": item.feed.category,
        }
        if item.feed
        else None,
    }


def _feed_health(feed: Feed, now) -> str:
    if not feed.enabled:
        return "paused"
    if feed.last_status == "error":
        return "error"
    if feed.last_success_at is None:
        return "never"
    succeeded = as_utc(feed.last_success_at)
    age = (now - succeeded).total_seconds() if succeeded else 0
    if age > max((feed.poll_interval or 1800) * 2.5, 7200):
        return "stale"
    return "ok"


def _feed_payload(feed: Feed, item_count: int, now) -> dict:
    return {
        "id": feed.id,
        "name": feed.name,
        "url": feed.url,
        "category": feed.category,
        "enabled": feed.enabled,
        "poll_interval": feed.poll_interval,
        "last_fetch_at": iso_z(feed.last_fetch_at),
        "last_success_at": iso_z(feed.last_success_at),
        "next_fetch_at": iso_z(feed.next_fetch_at),
        "last_status": feed.last_status,
        "last_error": feed.last_error,
        "last_item_count": feed.last_item_count,
        "consecutive_failures": feed.consecutive_failures,
        "refresh_requested": feed.refresh_requested,
        "item_count": item_count,
        "health": _feed_health(feed, now),
    }


def _resolve_tags(db: Session, names: List[str]) -> List[Tag]:
    """Get or create Tag rows for already-normalized names."""
    resolved: List[Tag] = []
    for name in names:
        tag = db.scalar(select(Tag).where(Tag.name == name))
        if tag is None:
            tag = Tag(name=name)
            db.add(tag)
            db.flush()
        resolved.append(tag)
    return resolved


def _chunked(values: List[int], size: int = 400) -> List[List[int]]:
    return [values[start : start + size] for start in range(0, len(values), size)]


def _channel_payload(channel: NotificationChannel, db: Session) -> dict:
    return {
        "id": channel.id,
        "name": channel.name,
        "kind": channel.kind,
        "enabled": channel.enabled,
        "min_severity": channel.min_severity,
        "kev_only": channel.kev_only,
        "batch_size": channel.batch_size,
        "tags": [tag.name for tag in channel.tags],
        "config": mask_config(channel.kind, channel.config),
        "cursor_item_id": channel.cursor_item_id,
        "pending": pending_count(db, channel),
        "last_sent_at": iso_z(channel.last_sent_at),
        "last_error": channel.last_error,
        "consecutive_failures": channel.consecutive_failures,
        "next_attempt_at": iso_z(channel.next_attempt_at),
        "created_at": iso_z(channel.created_at),
    }


# --------------------------------------------------------------------------- #
# Pages and health
# --------------------------------------------------------------------------- #


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "version": APP_VERSION,
            "kev_enabled": settings.kev_enabled,
            "notify_enabled": settings.notify_enabled,
            "refresh_seconds": 60,
        },
    )


@app.get("/healthz")
def healthz(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "version": APP_VERSION}


# --------------------------------------------------------------------------- #
# Overview
# --------------------------------------------------------------------------- #


@app.get("/api/overview")
def overview(db: Session = Depends(get_db)):
    now = utcnow()
    cutoff = now - timedelta(hours=24)
    from .models import ItemCVE

    items_total = db.scalar(select(func.count(Item.id))) or 0
    items_24h = db.scalar(
        select(func.count(Item.id)).where(_recent_clause(cutoff))
    ) or 0
    sev_rows = db.execute(
        select(Item.severity, func.count(Item.id))
        .where(_recent_clause(cutoff))
        .group_by(Item.severity)
    ).all()
    severity_24h = {row[0]: row[1] for row in sev_rows}
    critical_high = int(severity_24h.get("critical", 0)) + int(severity_24h.get("high", 0))
    kev_items = db.scalar(
        select(func.count(Item.id)).where(Item.is_kev.is_(True))
    ) or 0
    kev_catalog = db.scalar(select(func.count(KevEntry.cve_id))) or 0
    kev_ransomware = db.scalar(
        select(func.count(KevEntry.cve_id)).where(KevEntry.known_ransomware.is_(True))
    ) or 0
    cve_mentions = db.scalar(select(func.count(ItemCVE.id))) or 0

    feeds_total = db.scalar(select(func.count(Feed.id))) or 0
    feeds_enabled = db.scalar(
        select(func.count(Feed.id)).where(Feed.enabled.is_(True))
    ) or 0
    feed_rows = db.scalars(select(Feed).order_by(Feed.name)).all()
    feeds_ok = sum(1 for feed in feed_rows if _feed_health(feed, now) == "ok")
    feeds_error = sum(1 for feed in feed_rows if _feed_health(feed, now) == "error")
    last_ingest = db.scalar(select(func.max(Feed.last_success_at)))
    last_item = db.scalar(select(func.max(Item.published_at)))
    worker_heartbeat = parse_iso(get_meta(db, "worker_heartbeat"))
    worker_age = (now - worker_heartbeat).total_seconds() if worker_heartbeat else None

    channels_total = db.scalar(select(func.count(NotificationChannel.id))) or 0
    channels_enabled = db.scalar(
        select(func.count(NotificationChannel.id)).where(NotificationChannel.enabled.is_(True))
    ) or 0
    channels_error = db.scalar(
        select(func.count(NotificationChannel.id)).where(
            NotificationChannel.consecutive_failures > 0
        )
    ) or 0
    notifications_24h = db.scalar(
        select(func.count(NotificationLog.id)).where(
            NotificationLog.created_at >= cutoff,
            NotificationLog.status.in_(("sent", "test")),
        )
    ) or 0
    tags_total = db.scalar(select(func.count(Tag.id))) or 0

    return {
        "items_total": items_total,
        "items_24h": items_24h,
        "critical_high_24h": critical_high,
        "severity_24h": {
            key: int(severity_24h.get(key, 0))
            for key in ("critical", "high", "medium", "low", "info")
        },
        "kev_items": kev_items,
        "kev_catalog": kev_catalog,
        "kev_ransomware": kev_ransomware,
        "cve_mentions": cve_mentions,
        "feeds_total": feeds_total,
        "feeds_enabled": feeds_enabled,
        "feeds_ok": feeds_ok,
        "feeds_error": feeds_error,
        "channels_total": channels_total,
        "channels_enabled": channels_enabled,
        "channels_error": channels_error,
        "notifications_24h": notifications_24h,
        "tags_total": tags_total,
        "last_ingest_at": iso_z(last_ingest),
        "last_item_at": iso_z(last_item),
        "kev_last_sync": get_meta(db, "kev_last_sync"),
        "kev_last_error": get_meta(db, "kev_last_error"),
        "worker_heartbeat": iso_z(worker_heartbeat),
        "worker_online": bool(worker_age is not None and worker_age < 120),
        "server_time": iso_z(now),
    }


# --------------------------------------------------------------------------- #
# Items
# --------------------------------------------------------------------------- #


@app.get("/api/items")
def list_items(
    q: Optional[str] = None,
    severity: Optional[str] = None,
    feed_id: Optional[int] = None,
    kev: Optional[bool] = None,
    tag: Optional[str] = None,
    since_hours: int = Query(default=0, ge=0, le=24 * 365),
    sort: str = Query(default="newest", pattern="^(newest|oldest|severity)$"),
    page: int = Query(default=1, ge=1, le=10000),
    per_page: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    conditions = _item_conditions(
        q, _csv_values(severity), feed_id, kev, since_hours, normalize_tags(_csv_values(tag))
    )
    total = db.scalar(select(func.count(Item.id)).where(*conditions)) or 0

    if sort == "oldest":
        ordering = [Item.published_at.asc(), Item.id.asc()]
    elif sort == "severity":
        rank = case(
            {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4},
            value=Item.severity,
            else_=5,
        )
        ordering = [rank.asc(), Item.published_at.desc(), Item.id.desc()]
    else:
        ordering = [Item.published_at.desc(), Item.id.desc()]

    rows = db.scalars(
        select(Item)
        .where(*conditions)
        .options(selectinload(Item.cves), joinedload(Item.feed))
        .order_by(*ordering)
        .offset((page - 1) * per_page)
        .limit(per_page)
    ).all()
    return {
        "items": [_item_payload(item) for item in rows],
        "page": page,
        "per_page": per_page,
        "total": total,
        "has_more": page * per_page < total,
    }


@app.get("/api/items/{item_id}")
def get_item(item_id: int, db: Session = Depends(get_db)):
    item = db.scalar(
        select(Item)
        .where(Item.id == item_id)
        .options(selectinload(Item.cves), joinedload(Item.feed))
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Item tidak ditemukan")
    return _item_payload(item)


@app.get("/api/export.csv")
def export_csv(
    q: Optional[str] = None,
    severity: Optional[str] = None,
    feed_id: Optional[int] = None,
    kev: Optional[bool] = None,
    tag: Optional[str] = None,
    since_hours: int = Query(default=0, ge=0, le=24 * 365),
    db: Session = Depends(get_db),
):
    conditions = _item_conditions(
        q, _csv_values(severity), feed_id, kev, since_hours, normalize_tags(_csv_values(tag))
    )
    rows = db.scalars(
        select(Item)
        .where(*conditions)
        .options(selectinload(Item.cves), selectinload(Item.tags), joinedload(Item.feed))
        .order_by(Item.published_at.desc(), Item.id.desc())
        .limit(10000)
    ).all()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "published_at",
            "source",
            "category",
            "severity",
            "cvss",
            "kev",
            "cves",
            "tags",
            "title",
            "link",
            "summary",
        ]
    )
    for item in rows:
        writer.writerow(
            [
                iso_z(item.published_at) or "",
                item.feed.name if item.feed else "",
                item.feed.category if item.feed else "",
                item.severity,
                item.cvss_score if item.cvss_score is not None else "",
                "yes" if item.is_kev else "no",
                ";".join(sorted({cve.cve_id for cve in item.cves})),
                ";".join(tag.name for tag in item.tags),
                item.title,
                item.link or "",
                (item.summary or "").replace("\n", " "),
            ]
        )
    filename = "vulnradar_%s.csv" % utcnow().strftime("%Y%m%d_%H%M")
    return Response(
        content="\ufeff" + buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="%s"' % filename},
    )


# --------------------------------------------------------------------------- #
# Labels / tags
# --------------------------------------------------------------------------- #

MAX_BULK_ITEMS = 2000


@app.get("/api/tags")
def list_tags(db: Session = Depends(get_db)):
    item_counts = dict(
        db.execute(
            select(item_tags.c.tag_id, func.count(item_tags.c.item_id)).group_by(item_tags.c.tag_id)
        ).all()
    )
    channel_counts = dict(
        db.execute(
            select(
                notification_channel_tags.c.tag_id,
                func.count(notification_channel_tags.c.channel_id),
            ).group_by(notification_channel_tags.c.tag_id)
        ).all()
    )
    rows = db.scalars(select(Tag).order_by(Tag.name)).all()
    return {
        "tags": [
            {
                "name": tag.name,
                "item_count": int(item_counts.get(tag.id, 0)),
                "channel_count": int(channel_counts.get(tag.id, 0)),
            }
            for tag in rows
        ]
    }


@app.put("/api/items/{item_id}/tags")
def set_item_tags(item_id: int, payload: ItemTagsUpdate, db: Session = Depends(get_db)):
    item = db.scalar(
        select(Item)
        .where(Item.id == item_id)
        .options(selectinload(Item.cves), selectinload(Item.tags), joinedload(Item.feed))
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Item tidak ditemukan")
    item.tags = _resolve_tags(db, normalize_tags(payload.tags))
    db.commit()
    item = db.scalar(
        select(Item)
        .where(Item.id == item_id)
        .options(selectinload(Item.cves), selectinload(Item.tags), joinedload(Item.feed))
    )
    return _item_payload(item)


@app.post("/api/tags/bulk")
def bulk_tags(payload: TagBulkRequest, db: Session = Depends(get_db)):
    action = payload.action
    names = normalize_tags(payload.tags)
    if action in {"add", "remove"} and not names:
        raise HTTPException(status_code=400, detail="Isi minimal satu label")

    has_filter = bool(
        payload.ids
        or payload.q
        or payload.severity
        or payload.feed_id
        or payload.kev is not None
        or payload.tag
        or payload.since_hours
    )
    if action == "clear" and not has_filter:
        raise HTTPException(
            status_code=400,
            detail="Tentukan filter pencarian atau daftar id agar tidak membersihkan semua item",
        )

    if payload.ids:
        explicit = sorted({int(value) for value in payload.ids})[:MAX_BULK_ITEMS]
        conditions = [Item.id.in_(explicit)] if explicit else [Item.id < 0]
    else:
        conditions = _item_conditions(
            payload.q,
            _csv_values(payload.severity),
            payload.feed_id,
            payload.kev,
            payload.since_hours,
            normalize_tags(_csv_values(payload.tag)),
        )
    matched = int(db.scalar(select(func.count(Item.id)).where(*conditions)) or 0)
    if matched > MAX_BULK_ITEMS:
        raise HTTPException(
            status_code=400,
            detail="Filter cocok dengan %d item (batas %d). Persempit pencarian atau rentang waktu."
            % (matched, MAX_BULK_ITEMS),
        )
    item_ids = list(db.scalars(select(Item.id).where(*conditions)).all())

    changed = 0
    if action == "clear":
        for chunk in _chunked(item_ids, 400):
            result = db.execute(delete(item_tags).where(item_tags.c.item_id.in_(chunk)))
            changed += result.rowcount or 0
    elif action == "remove":
        tag_rows = db.scalars(select(Tag).where(Tag.name.in_(names))).all()
        tag_ids = [tag.id for tag in tag_rows]
        for tag_id in tag_ids:
            for chunk in _chunked(item_ids, 400):
                result = db.execute(
                    delete(item_tags).where(
                        item_tags.c.item_id.in_(chunk), item_tags.c.tag_id == tag_id
                    )
                )
                changed += result.rowcount or 0
    else:
        tag_rows = _resolve_tags(db, names)
        tag_ids = [tag.id for tag in tag_rows]
        existing = set()
        for tag_id in tag_ids:
            for chunk in _chunked(item_ids, 400):
                rows = db.execute(
                    select(item_tags.c.item_id).where(
                        item_tags.c.item_id.in_(chunk), item_tags.c.tag_id == tag_id
                    )
                ).all()
                existing.update((row[0], tag_id) for row in rows)
        missing = [
            {"item_id": item_id, "tag_id": tag_id}
            for item_id in item_ids
            for tag_id in tag_ids
            if (item_id, tag_id) not in existing
        ]
        for start in range(0, len(missing), 400):
            db.execute(insert(item_tags), missing[start : start + 400])
        changed = len(missing)

    db.commit()
    return {
        "action": action,
        "matched": len(item_ids),
        "changed": changed,
        "tags": names,
    }


# --------------------------------------------------------------------------- #
# Feeds
# --------------------------------------------------------------------------- #


@app.get("/api/feeds")
def list_feeds(db: Session = Depends(get_db)):
    now = utcnow()
    counts = dict(
        db.execute(
            select(Item.feed_id, func.count(Item.id)).group_by(Item.feed_id)
        ).all()
    )
    feeds = db.scalars(select(Feed).order_by(Feed.name)).all()
    return {"feeds": [_feed_payload(feed, int(counts.get(feed.id, 0)), now) for feed in feeds]}


@app.post("/api/feeds", status_code=201)
def create_feed(payload: FeedCreate, db: Session = Depends(get_db)):
    try:
        url = validate_feed_url(payload.url, allow_private=settings.allow_private_feeds)
    except UnsafeURLError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if db.scalar(select(Feed.id).where(Feed.url == url)):
        raise HTTPException(status_code=409, detail="URL feed sudah terdaftar")
    feed = Feed(
        name=payload.name,
        url=url,
        category=payload.category,
        enabled=payload.enabled,
        poll_interval=payload.interval_minutes * 60,
        next_fetch_at=utcnow(),
        last_status="never",
    )
    db.add(feed)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="URL feed sudah terdaftar")
    db.refresh(feed)
    return _feed_payload(feed, 0, utcnow())


@app.patch("/api/feeds/{feed_id}")
def update_feed(feed_id: int, payload: FeedUpdate, db: Session = Depends(get_db)):
    feed = db.get(Feed, feed_id)
    if feed is None:
        raise HTTPException(status_code=404, detail="Feed tidak ditemukan")
    data = payload.model_dump(exclude_unset=True)
    if "url" in data and data["url"]:
        try:
            url = validate_feed_url(data["url"], allow_private=settings.allow_private_feeds)
        except UnsafeURLError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        duplicate = db.scalar(
            select(Feed.id).where(Feed.url == url, Feed.id != feed_id)
        )
        if duplicate:
            raise HTTPException(status_code=409, detail="URL feed sudah terdaftar")
        feed.url = url
        feed.etag = None
        feed.last_modified = None
        feed.next_fetch_at = utcnow()
    if "name" in data and data["name"]:
        feed.name = data["name"]
    if "category" in data and data["category"]:
        feed.category = data["category"]
    if "interval_minutes" in data and data["interval_minutes"]:
        feed.poll_interval = int(data["interval_minutes"]) * 60
        feed.next_fetch_at = utcnow()
    if "enabled" in data and data["enabled"] is not None:
        feed.enabled = bool(data["enabled"])
        if feed.enabled:
            feed.next_fetch_at = utcnow()
    db.commit()
    db.refresh(feed)
    count = db.scalar(select(func.count(Item.id)).where(Item.feed_id == feed.id)) or 0
    return _feed_payload(feed, int(count), utcnow())


@app.delete("/api/feeds/{feed_id}", status_code=204)
def delete_feed(feed_id: int, db: Session = Depends(get_db)):
    feed = db.get(Feed, feed_id)
    if feed is None:
        raise HTTPException(status_code=404, detail="Feed tidak ditemukan")
    db.delete(feed)
    db.commit()
    return Response(status_code=204)


@app.post("/api/feeds/{feed_id}/fetch")
def fetch_feed_now(feed_id: int, db: Session = Depends(get_db)):
    feed = db.get(Feed, feed_id)
    if feed is None:
        raise HTTPException(status_code=404, detail="Feed tidak ditemukan")
    feed.refresh_requested = True
    feed.next_fetch_at = utcnow()
    db.commit()
    return {"queued": True, "feed_id": feed_id}


@app.post("/api/feeds/fetch-all")
def fetch_all(db: Session = Depends(get_db)):
    db.execute(
        update(Feed)
        .where(Feed.enabled.is_(True))
        .values(refresh_requested=True, next_fetch_at=utcnow())
    )
    db.commit()
    return {"queued": True}


@app.post("/api/feeds/preview")
async def feed_preview(payload: PreviewRequest):
    try:
        async with make_async_client() as client:
            result = await preview_feed(client, payload.url)
        return result
    except UnsafeURLError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except FeedError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception as exc:  # noqa: BLE001
        logger.warning("preview gagal: %s", exc)
        raise HTTPException(status_code=502, detail="Gagal mengambil feed: %s" % exc)


# --------------------------------------------------------------------------- #
# Notification channels
# --------------------------------------------------------------------------- #


def _channel_config_error(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


@app.get("/api/channels")
def list_channels(db: Session = Depends(get_db)):
    rows = db.scalars(select(NotificationChannel).order_by(NotificationChannel.id)).all()
    payloads = [_channel_payload(channel, db) for channel in rows]
    cutoff = utcnow() - timedelta(hours=24)
    sent_24h = db.scalar(
        select(func.count(NotificationLog.id)).where(
            NotificationLog.created_at >= cutoff,
            NotificationLog.status.in_(("sent", "test")),
        )
    ) or 0
    return {
        "channels": payloads,
        "notify_enabled": settings.notify_enabled,
        "stats": {
            "total": len(rows),
            "enabled": sum(1 for channel in rows if channel.enabled),
            "error": sum(1 for channel in rows if channel.consecutive_failures),
            "pending": sum(int(payload["pending"]) for payload in payloads),
            "sent_24h": sent_24h,
        },
    }


@app.post("/api/channels", status_code=201)
def create_channel(payload: ChannelCreate, db: Session = Depends(get_db)):
    try:
        config = prepare_config(payload.kind, payload.config)
    except (ChannelConfigError, UnsafeURLError) as exc:
        raise _channel_config_error(exc)
    channel = NotificationChannel(
        name=payload.name,
        kind=payload.kind,
        enabled=payload.enabled,
        min_severity=payload.min_severity,
        kev_only=payload.kev_only,
        batch_size=payload.batch_size,
        config=config,
        cursor_item_id=backfill_cursor(db, payload.backfill_hours),
    )
    channel.tags = _resolve_tags(db, normalize_tags(payload.tags))
    db.add(channel)
    db.commit()
    db.refresh(channel)
    return _channel_payload(channel, db)


@app.patch("/api/channels/{channel_id}")
def update_channel(channel_id: int, payload: ChannelUpdate, db: Session = Depends(get_db)):
    channel = db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Channel notifikasi tidak ditemukan")
    data = payload.model_dump(exclude_unset=True)
    new_kind = data.get("kind") or channel.kind
    if "config" in data or "kind" in data:
        existing = channel.config if new_kind == channel.kind else None
        incoming = data.get("config")
        if incoming is None:
            incoming = dict(channel.config or {}) if existing else {}
        try:
            config = prepare_config(new_kind, incoming, existing)
        except (ChannelConfigError, UnsafeURLError) as exc:
            raise _channel_config_error(exc)
        channel.kind = new_kind
        channel.config = config
    if "name" in data and data["name"]:
        channel.name = data["name"]
    if "enabled" in data and data["enabled"] is not None:
        channel.enabled = bool(data["enabled"])
    if "min_severity" in data and data["min_severity"]:
        channel.min_severity = data["min_severity"]
    if "kev_only" in data and data["kev_only"] is not None:
        channel.kev_only = bool(data["kev_only"])
    if "batch_size" in data and data["batch_size"]:
        channel.batch_size = int(data["batch_size"])
    if "tags" in data and data["tags"] is not None:
        channel.tags = _resolve_tags(db, normalize_tags(data["tags"]))
    db.commit()
    db.refresh(channel)
    return _channel_payload(channel, db)


@app.delete("/api/channels/{channel_id}", status_code=204)
def delete_channel(channel_id: int, db: Session = Depends(get_db)):
    channel = db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Channel notifikasi tidak ditemukan")
    db.delete(channel)
    db.commit()
    return Response(status_code=204)


@app.post("/api/channels/{channel_id}/test")
async def test_channel(channel_id: int, db: Session = Depends(get_db)):
    channel = db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Channel notifikasi tidak ditemukan")
    async with make_async_client() as client:
        result = await deliver_channel(db, channel, client, sample=True)
    if not result.get("ok"):
        raise HTTPException(status_code=422, detail=result.get("detail") or "Pengiriman tes gagal")
    return result


@app.get("/api/channels/{channel_id}/logs")
def channel_logs(
    channel_id: int,
    limit: int = Query(default=30, ge=1, le=200),
    db: Session = Depends(get_db),
):
    channel = db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Channel notifikasi tidak ditemukan")
    rows = db.scalars(
        select(NotificationLog)
        .where(NotificationLog.channel_id == channel_id)
        .order_by(NotificationLog.created_at.desc(), NotificationLog.id.desc())
        .limit(limit)
    ).all()
    return {
        "logs": [
            {
                "id": row.id,
                "status": row.status,
                "item_count": row.item_count,
                "first_item_id": row.first_item_id,
                "last_item_id": row.last_item_id,
                "detail": row.detail,
                "created_at": iso_z(row.created_at),
            }
            for row in rows
        ]
    }


# --------------------------------------------------------------------------- #
# KEV catalog
# --------------------------------------------------------------------------- #


@app.get("/api/kev")
def list_kev(
    q: Optional[str] = None,
    ransomware: Optional[bool] = None,
    recent: Optional[bool] = None,
    page: int = Query(default=1, ge=1, le=10000),
    per_page: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    conditions = []
    if q:
        pattern = "%%%s%%" % _escape_like(q.strip()[:200])
        conditions.append(
            or_(
                KevEntry.cve_id.ilike(pattern, escape="\\"),
                KevEntry.vendor.ilike(pattern, escape="\\"),
                KevEntry.product.ilike(pattern, escape="\\"),
                KevEntry.name.ilike(pattern, escape="\\"),
            )
        )
    if ransomware is True:
        conditions.append(KevEntry.known_ransomware.is_(True))
    recent_cutoff = utcnow() - timedelta(days=30)
    if recent is True:
        conditions.append(KevEntry.date_added >= recent_cutoff)
    total = db.scalar(select(func.count(KevEntry.cve_id)).where(*conditions)) or 0
    rows = db.scalars(
        select(KevEntry)
        .where(*conditions)
        .order_by(
            case((KevEntry.date_added.is_(None), 1), else_=0).asc(),
            KevEntry.date_added.desc(),
        )
        .offset((page - 1) * per_page)
        .limit(per_page)
    ).all()
    catalog_total = db.scalar(select(func.count(KevEntry.cve_id))) or 0
    ransomware_total = db.scalar(
        select(func.count(KevEntry.cve_id)).where(KevEntry.known_ransomware.is_(True))
    ) or 0
    recent_total = db.scalar(
        select(func.count(KevEntry.cve_id)).where(KevEntry.date_added >= recent_cutoff)
    ) or 0
    return {
        "items": [
            {
                "cve_id": row.cve_id,
                "vendor": row.vendor,
                "product": row.product,
                "name": row.name,
                "description": row.description,
                "required_action": row.required_action,
                "date_added": iso_z(row.date_added),
                "due_date": iso_z(row.due_date),
                "known_ransomware": row.known_ransomware,
            }
            for row in rows
        ],
        "page": page,
        "per_page": per_page,
        "total": total,
        "has_more": page * per_page < total,
        "stats": {
            "catalog_total": catalog_total,
            "ransomware_total": ransomware_total,
            "recent_total": recent_total,
            "last_sync": get_meta(db, "kev_last_sync"),
            "last_error": get_meta(db, "kev_last_error"),
        },
    }


@app.post("/api/kev/sync")
async def kev_sync_now():
    async with KEV_LOCK:
        try:
            async with make_async_client() as client:
                with session_scope() as session:
                    result = await sync_kev(session, client)
            return {"ok": True, **result}
        except Exception as exc:  # noqa: BLE001
            logger.warning("manual KEV sync gagal: %s", exc)
            raise HTTPException(status_code=502, detail="Sync KEV gagal: %s" % exc)
