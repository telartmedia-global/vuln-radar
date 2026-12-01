"""Ingestion worker: schedules feed polls, KEV sync and retention cleanup.

Runs as a separate container (`worker`) against the same database as the web
process. The web UI never blocks on outbound HTTP except for explicit actions
(preview a URL, manual KEV sync).
"""

from __future__ import annotations

import asyncio
import logging
import signal
from datetime import timedelta
from typing import List

import httpx
from sqlalchemy import delete, or_, select

from .config import settings
from .db import get_meta, init_db_retry, session_scope, set_meta
from .ingest import make_async_client, sync_feed
from .kev import kev_due, sync_kev
from .models import Feed, Item
from .notify import dispatch_pending
from .seeds import ensure_seeded
from .utils import iso_z, parse_iso, utcnow

logger = logging.getLogger("vulnradar.worker")


def _setup_logging() -> None:
    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


async def _sync_one(feed_id: int, client: httpx.AsyncClient, semaphore: asyncio.Semaphore) -> None:
    async with semaphore:
        try:
            with session_scope() as session:
                feed = session.get(Feed, feed_id)
                if feed is None or not feed.enabled:
                    return
                result = await sync_feed(session, feed, client)
                if result.ok:
                    logger.info(
                        "[%s] %s | %s", result.status, feed.name, result.message
                    )
        except Exception:  # noqa: BLE001
            logger.exception("unexpected failure while syncing feed %s", feed_id)


async def _maybe_sync_kev(client: httpx.AsyncClient) -> None:
    if not settings.kev_enabled:
        return
    with session_scope() as session:
        if not kev_due(session, settings.kev_sync_hours):
            return
    try:
        with session_scope() as session:
            result = await sync_kev(session, client)
        logger.info(
            "KEV catalog: %s entri, %s item ditandai",
            result.get("total"),
            result.get("marked_items"),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("KEV sync gagal: %s: %s", exc.__class__.__name__, exc)
        with session_scope() as session:
            set_meta(session, "kev_last_error", str(exc)[:500])


async def _maybe_dispatch(client: httpx.AsyncClient) -> None:
    if not settings.notify_enabled:
        return
    try:
        results = await dispatch_pending(client)
    except Exception:  # noqa: BLE001 - notifications must not kill ingestion
        logger.exception("dispatch notifikasi gagal")
        return
    sent = sum(int(result.get("sent") or 0) for result in results)
    failed = [result for result in results if not result.get("ok", True)]
    if sent:
        logger.info("notifikasi: %d item terkirim lewat %d channel", sent, len(results))
    for result in failed:
        logger.warning(
            "notifikasi channel %s gagal, retry %ss",
            result.get("channel"),
            result.get("retry_in", "?"),
        )


def _maybe_cleanup() -> None:
    if settings.retention_days <= 0:
        return
    with session_scope() as session:
        last = parse_iso(get_meta(session, "retention_last_run"))
        if last and utcnow() - last < timedelta(hours=23):
            return
        cutoff = utcnow() - timedelta(days=settings.retention_days)
        result = session.execute(delete(Item).where(Item.fetched_at < cutoff))
        deleted = result.rowcount or 0
        set_meta(session, "retention_last_run", iso_z(utcnow()) or "")
        if deleted:
            logger.info("retention: %d item lebih lama dari %d hari dihapus", deleted, settings.retention_days)


async def run() -> None:
    _setup_logging()
    logger.info("worker mulai (tick %ss, db dialect via %s)", settings.worker_tick_seconds, settings.database_url.split(":")[0])
    init_db_retry()
    with session_scope() as session:
        ensure_seeded(session)
        set_meta(session, "worker_heartbeat", iso_z(utcnow()) or "")
        set_meta(session, "worker_started_at", iso_z(utcnow()) or "")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # pragma: no cover - windows
            pass

    semaphore = asyncio.Semaphore(settings.fetch_concurrency)
    async with make_async_client() as client:
        await _maybe_sync_kev(client)
        while not stop.is_set():
            now = utcnow()
            with session_scope() as session:
                set_meta(session, "worker_heartbeat", iso_z(now) or "")
                due: List[int] = list(
                    session.scalars(
                        select(Feed.id)
                        .where(
                            Feed.enabled.is_(True),
                            or_(
                                Feed.next_fetch_at.is_(None),
                                Feed.next_fetch_at <= now,
                                Feed.refresh_requested.is_(True),
                            ),
                        )
                        .order_by(Feed.next_fetch_at.asc().nulls_first())
                        .limit(25)
                    ).all()
                )
            if due:
                logger.info("%d feed jatuh tempo", len(due))
                await asyncio.gather(*(_sync_one(fid, client, semaphore) for fid in due))
            await _maybe_sync_kev(client)
            await _maybe_dispatch(client)
            _maybe_cleanup()
            try:
                await asyncio.wait_for(stop.wait(), timeout=settings.worker_tick_seconds)
            except asyncio.TimeoutError:
                pass
    logger.info("worker berhenti")


def main() -> None:
    try:
        asyncio.run(run())
    except KeyboardInterrupt:  # pragma: no cover
        pass


if __name__ == "__main__":
    main()
