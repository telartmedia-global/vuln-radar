"""Runtime configuration, loaded from environment variables.

Kept dependency-free on purpose: the same values are consumed by the web
process and by the ingestion worker.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

APP_VERSION = "1.0.0"
BASE_DIR = Path(__file__).resolve().parent.parent


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    database_url: str
    log_level: str
    worker_tick_seconds: int
    default_poll_minutes: int
    kev_sync_hours: int
    retention_days: int
    max_feed_bytes: int
    max_entries_per_fetch: int
    allow_private_feeds: bool
    seed_default_feeds: bool
    kev_enabled: bool
    user_agent: str
    fetch_concurrency: int
    request_timeout: float
    feeds_file: Path
    data_dir: Path
    notify_enabled: bool
    public_base_url: str
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    smtp_from: str
    smtp_starttls: bool
    smtp_ssl: bool


def load_settings() -> Settings:
    data_dir = BASE_DIR / "data"
    default_db = "sqlite:///" + str(data_dir / "vulnradar.db")
    return Settings(
        database_url=os.getenv("DATABASE_URL", default_db),
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
        worker_tick_seconds=max(5, _int("WORKER_TICK_SECONDS", 15)),
        default_poll_minutes=max(5, _int("DEFAULT_POLL_MINUTES", 30)),
        kev_sync_hours=max(1, _int("KEV_SYNC_HOURS", 6)),
        retention_days=max(0, _int("RETENTION_DAYS", 180)),
        max_feed_bytes=max(1_000_000, _int("MAX_FEED_BYTES", 25 * 1024 * 1024)),
        max_entries_per_fetch=max(50, _int("MAX_ENTRIES_PER_FETCH", 500)),
        allow_private_feeds=_bool("ALLOW_PRIVATE_FEEDS", False),
        seed_default_feeds=_bool("SEED_DEFAULT_FEEDS", True),
        kev_enabled=_bool("KEV_ENABLED", True),
        user_agent=os.getenv(
            "FEED_USER_AGENT",
            "VulnRadar/1.0 (self-hosted SOC feed collector)",
        ),
        fetch_concurrency=max(1, _int("FETCH_CONCURRENCY", 3)),
        request_timeout=max(5.0, _float("REQUEST_TIMEOUT_SECONDS", 45.0)),
        feeds_file=Path(os.getenv("FEEDS_FILE", str(BASE_DIR / "config" / "feeds.yaml"))),
        data_dir=data_dir,
        notify_enabled=_bool("NOTIFY_ENABLED", True),
        public_base_url=os.getenv("PUBLIC_BASE_URL", "").rstrip("/"),
        smtp_host=os.getenv("SMTP_HOST", "").strip(),
        smtp_port=max(1, _int("SMTP_PORT", 587)),
        smtp_user=os.getenv("SMTP_USER", "").strip(),
        smtp_password=os.getenv("SMTP_PASSWORD", ""),
        smtp_from=os.getenv("SMTP_FROM", "").strip(),
        smtp_starttls=_bool("SMTP_STARTTLS", True),
        smtp_ssl=_bool("SMTP_SSL", False),
    )


settings = load_settings()
