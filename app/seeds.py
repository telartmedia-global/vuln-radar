"""Seed the default watchlist exactly once."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import List

import yaml
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import settings
from .db import get_meta, set_meta
from .models import Feed
from .security import validate_feed_url
from .utils import utcnow

logger = logging.getLogger("vulnradar.seed")


def load_watchlist() -> List[dict]:
    if not settings.feeds_file.exists():
        logger.warning("watchlist tidak ditemukan: %s", settings.feeds_file)
        return []
    with settings.feeds_file.open("r", encoding="utf-8") as handle:
        payload = yaml.safe_load(handle) or {}
    return payload.get("feeds") or []


def ensure_seeded(session: Session) -> int:
    if get_meta(session, "feeds_seeded") == "1" or not settings.seed_default_feeds:
        return 0
    created = 0
    now = utcnow()
    for index, row in enumerate(load_watchlist()):
        url = (row.get("url") or "").strip()
        name = (row.get("name") or "").strip()
        if not url or not name:
            continue
        try:
            validate_feed_url(url, allow_private=settings.allow_private_feeds)
        except ValueError as exc:
            logger.warning("lewati feed bawaan %s: %s", url, exc)
            continue
        if session.scalar(select(Feed.id).where(Feed.url == url)):
            continue
        minutes = int(row.get("interval_minutes") or settings.default_poll_minutes)
        feed = Feed(
            name=name,
            url=url,
            category=(row.get("category") or "vendor").strip().lower(),
            enabled=bool(row.get("enabled", True)),
            poll_interval=max(300, minutes * 60),
            next_fetch_at=now + timedelta(seconds=15 + index * 6),
            last_status="never",
        )
        try:
            with session.begin_nested():
                session.add(feed)
                session.flush()
            created += 1
        except IntegrityError:
            logger.warning("feed duplikat dilewati: %s", url)
    set_meta(session, "feeds_seeded", "1")
    session.commit()
    logger.info("%d feed bawaan ditambahkan", created)
    return created
