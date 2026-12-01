"""Feed acquisition and normalization: HTTP, RSS/Atom parsing, persistence."""

from __future__ import annotations

import calendar
import logging
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional
from urllib.parse import urljoin, urlparse

import feedparser
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .models import Feed, Item, ItemCVE, KevEntry
from .security import validate_feed_url
from .utils import (
    as_utc,
    clean_title,
    extract_cves,
    infer_severity,
    iso_z,
    make_item_key,
    strip_html,
    truncate,
    utcnow,
)

logger = logging.getLogger("vulnradar.ingest")

ACCEPT_HEADER = (
    "application/rss+xml, application/atom+xml, application/xml;q=0.9, "
    "text/xml;q=0.9, application/json;q=0.8, */*;q=0.5"
)


class FeedError(Exception):
    pass


@dataclass
class ParsedEntry:
    item_key: str
    title: str
    link: Optional[str]
    summary: str
    author: Optional[str]
    published_at: Optional[datetime]
    cves: List[str]


@dataclass
class ParsedFeed:
    title: str
    entries: List[ParsedEntry] = field(default_factory=list)
    version: str = ""


@dataclass
class FetchOutcome:
    not_modified: bool
    content: bytes = b""
    etag: Optional[str] = None
    last_modified: Optional[str] = None
    content_type: str = ""


@dataclass
class SyncResult:
    feed_id: int
    feed_name: str
    ok: bool
    status: str
    new_items: int = 0
    message: str = ""


def make_async_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        # Host NO_PROXY values such as "[::1]" or a CIDR make httpx raise InvalidURL
        # while parsing env mounts; .netrc credentials would also leak to feed hosts.
        trust_env=False,
        timeout=httpx.Timeout(settings.request_timeout, connect=15.0),
        follow_redirects=True,
        max_redirects=4,
        headers={
            "User-Agent": settings.user_agent,
            "Accept": ACCEPT_HEADER,
            "Accept-Language": "en-US,en;q=0.8",
        },
        limits=httpx.Limits(max_connections=8, max_keepalive_connections=4),
    )


async def fetch_raw(
    client: httpx.AsyncClient,
    url: str,
    etag: Optional[str] = None,
    last_modified: Optional[str] = None,
    max_bytes: Optional[int] = None,
) -> FetchOutcome:
    limit = max_bytes or settings.max_feed_bytes
    headers = {}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    try:
        async with client.stream("GET", url, headers=headers) as response:
            if response.status_code == 304:
                return FetchOutcome(
                    not_modified=True,
                    etag=response.headers.get("ETag") or etag,
                    last_modified=response.headers.get("Last-Modified") or last_modified,
                )
            if response.status_code >= 400:
                raise FeedError("HTTP %d dari server feed" % response.status_code)
            length = response.headers.get("Content-Length")
            if length and length.isdigit() and int(length) > limit:
                raise FeedError("response terlalu besar (%s byte)" % length)
            buffer = bytearray()
            async for chunk in response.aiter_bytes():
                buffer.extend(chunk)
                if len(buffer) > limit:
                    raise FeedError("response melebihi batas %d byte" % limit)
            if not buffer:
                raise FeedError("response kosong")
            return FetchOutcome(
                not_modified=False,
                content=bytes(buffer),
                etag=response.headers.get("ETag"),
                last_modified=response.headers.get("Last-Modified"),
                content_type=response.headers.get("Content-Type", ""),
            )
    except httpx.TimeoutException as exc:
        raise FeedError("timeout saat menghubungi feed") from exc
    except httpx.HTTPError as exc:
        raise FeedError("gagal mengambil feed: %s" % exc.__class__.__name__) from exc


def _entry_datetime(entry) -> Optional[datetime]:
    for attr in ("published_parsed", "updated_parsed", "created_parsed"):
        value = getattr(entry, attr, None) or (
            entry.get(attr) if hasattr(entry, "get") else None
        )
        if value:
            try:
                stamp = calendar.timegm(value)
                return datetime.fromtimestamp(stamp, tz=timezone.utc)
            except (TypeError, ValueError, OverflowError):
                continue
    return None


def _entry_link(entry, base_url: str) -> Optional[str]:
    link = (entry.get("link") or "").strip()
    if not link:
        return None
    if not link.startswith(("http://", "https://")):
        link = urljoin(base_url, link)
    if urlparse(link).scheme not in {"http", "https"}:
        return None
    return link


def _entry_summary(entry) -> str:
    raw = entry.get("summary") or entry.get("description") or ""
    if not raw and entry.get("content"):
        try:
            raw = entry["content"][0].get("value", "")
        except (IndexError, AttributeError, TypeError):
            raw = ""
    return strip_html(raw)


def parse_feed(content: bytes, source_url: str) -> ParsedFeed:
    parsed = feedparser.parse(content)
    feed_title = clean_title(parsed.feed.get("title") if parsed.feed else "")
    entries: List[ParsedEntry] = []
    seen: set = set()

    for entry in parsed.entries:
        title = clean_title(entry.get("title"))
        link = _entry_link(entry, source_url)
        summary = _entry_summary(entry)
        published_at = _entry_datetime(entry)
        guid = (entry.get("id") or entry.get("guid") or "").strip()
        key = make_item_key(guid or link or title, iso_z(published_at) or "", title)
        if key in seen:
            continue
        seen.add(key)
        text = "%s. %s" % (title, summary)
        entries.append(
            ParsedEntry(
                item_key=key,
                title=truncate(title, 500) or "(untitled)",
                link=link,
                summary=summary,
                author=truncate(entry.get("author"), 300),
                published_at=published_at,
                cves=extract_cves(text),
            )
        )
        if len(entries) >= settings.max_entries_per_fetch:
            break

    if not entries:
        if parsed.bozo:
            raise FeedError(
                "konten bukan feed RSS/Atom yang valid (%s)"
                % str(getattr(parsed, "bozo_exception", "parse error"))[:180]
            )
        raise FeedError("feed tidak memiliki entri")

    return ParsedFeed(title=feed_title, entries=entries, version=str(parsed.get("version", "")))


def _chunks(values: List[str], size: int = 400) -> Iterable[List[str]]:
    for start in range(0, len(values), size):
        yield values[start : start + size]


def store_entries(session: Session, feed: Feed, parsed: ParsedFeed) -> int:
    existing = set(
        session.scalars(select(Item.item_key).where(Item.feed_id == feed.id)).all()
    )
    all_cves = sorted({cve for entry in parsed.entries for cve in entry.cves})
    kev_ids: set = set()
    for chunk in _chunks(all_cves):
        kev_ids.update(
            session.scalars(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(chunk))).all()
        )

    now = utcnow()
    new_items = 0
    for entry in parsed.entries:
        if entry.item_key in existing:
            continue
        existing.add(entry.item_key)
        is_kev = any(cve in kev_ids for cve in entry.cves)
        severity, score = infer_severity("%s. %s" % (entry.title, entry.summary), is_kev)
        item = Item(
            feed_id=feed.id,
            item_key=entry.item_key,
            title=entry.title,
            link=entry.link,
            summary=entry.summary,
            author=entry.author,
            published_at=entry.published_at or now,
            fetched_at=now,
            severity=severity,
            cvss_score=score,
            is_kev=is_kev,
        )
        session.add(item)
        session.flush()
        for cve in entry.cves:
            session.add(ItemCVE(item_id=item.id, cve_id=cve))
        new_items += 1
    return new_items


def _schedule(feed: Feed, success: bool) -> datetime:
    now = utcnow()
    interval = max(300, feed.poll_interval or settings.default_poll_minutes * 60)
    if success:
        jitter = random.uniform(0.92, 1.08)
        return now + timedelta(seconds=interval * jitter)
    failures = max(1, feed.consecutive_failures)
    backoff = min(interval, 300 * (2 ** min(failures - 1, 3)))
    return now + timedelta(seconds=max(300, backoff))


async def sync_feed(session: Session, feed: Feed, client: httpx.AsyncClient) -> SyncResult:
    started = utcnow()
    feed.last_fetch_at = started
    feed.refresh_requested = False
    try:
        validate_feed_url(feed.url, allow_private=settings.allow_private_feeds)
        outcome = await fetch_raw(
            client,
            feed.url,
            etag=feed.etag,
            last_modified=feed.last_modified,
        )
        feed.last_success_at = started
        feed.consecutive_failures = 0
        feed.last_error = None
        if outcome.not_modified:
            feed.last_status = "not_modified"
            feed.next_fetch_at = _schedule(feed, True)
            session.commit()
            return SyncResult(feed.id, feed.name, True, "not_modified", 0, "not modified")

        parsed = parse_feed(outcome.content, feed.url)
        new_items = store_entries(session, feed, parsed)
        feed.etag = outcome.etag or feed.etag
        feed.last_modified = outcome.last_modified or feed.last_modified
        if not feed.name or feed.name.startswith("http"):
            feed.name = parsed.title or feed.name
        feed.last_status = "ok"
        feed.last_item_count = len(parsed.entries)
        feed.next_fetch_at = _schedule(feed, True)
        session.commit()
        return SyncResult(
            feed.id,
            feed.name,
            True,
            "ok",
            new_items,
            "%d entri, %d baru" % (len(parsed.entries), new_items),
        )
    except Exception as exc:  # noqa: BLE001 - any failure must not kill the worker
        session.rollback()
        feed = session.get(Feed, feed.id) or feed
        feed.last_fetch_at = started
        feed.last_status = "error"
        feed.last_error = truncate("%s: %s" % (exc.__class__.__name__, exc), 500)
        feed.consecutive_failures = (feed.consecutive_failures or 0) + 1
        feed.next_fetch_at = _schedule(feed, False)
        session.commit()
        logger.warning("feed %s gagal: %s", feed.name, feed.last_error)
        return SyncResult(feed.id, feed.name, False, "error", 0, feed.last_error or "error")


async def preview_feed(client: httpx.AsyncClient, url: str) -> dict:
    validate_feed_url(url, allow_private=settings.allow_private_feeds)
    outcome = await fetch_raw(client, url, max_bytes=min(settings.max_feed_bytes, 8 * 1024 * 1024))
    if outcome.not_modified:
        raise FeedError("server mengembalikan 304 untuk permintaan tanpa cache")
    parsed = parse_feed(outcome.content, url)
    return {
        "title": parsed.title or urlparse(url).hostname,
        "format": parsed.version or "rss/atom",
        "entry_count": len(parsed.entries),
        "sample": [
            {
                "title": entry.title,
                "link": entry.link,
                "published_at": iso_z(entry.published_at),
                "cves": entry.cves,
            }
            for entry in parsed.entries[:5]
        ],
    }
