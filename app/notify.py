"""Notification channels: email, generic webhook, Slack and Telegram.

Delivery is cursor-based: every channel remembers the last ``Item.id`` it
handled, so each newly ingested item is announced once. Channels can be
narrowed by minimum severity, KEV-only flag and labels shared with the stream
bulk-tagging UI.

A failing channel backs off independently; it never blocks ingestion, the web
process or other channels. Configuration is stored as JSON and secrets are
masked before leaving the API.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import json
import logging
import re
import smtplib
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formataddr
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload, selectinload

from .config import settings
from .db import session_scope
from .models import Item, NotificationChannel, NotificationLog, Tag
from .security import UnsafeURLError, validate_feed_url
from .utils import SEVERITY_ORDER, iso_z, normalize_tags, truncate, utcnow

logger = logging.getLogger("vulnradar.notify")

KINDS = ("email", "webhook", "slack", "telegram")
SEV_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}
SECRET_FIELDS = {
    "email": ("smtp_password",),
    "webhook": ("secret",),
    "slack": ("webhook_url",),
    "telegram": ("bot_token",),
}
ALLOWED_FIELDS = {
    "email": {
        "to",
        "from_address",
        "smtp_host",
        "smtp_port",
        "smtp_user",
        "smtp_password",
        "use_starttls",
        "use_ssl",
        "subject_prefix",
    },
    "webhook": {"url", "secret", "headers"},
    "slack": {"webhook_url", "channel", "username"},
    "telegram": {"bot_token", "chat_id", "message_thread_id"},
}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MASK = "\u2022" * 6
TEST_ITEM_LIMIT = 3


class ChannelConfigError(ValueError):
    """Invalid channel configuration supplied by the user."""


# --------------------------------------------------------------------------- #
# Configuration helpers
# --------------------------------------------------------------------------- #


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = re.split(r"[,;\n]+", value)
    elif isinstance(value, (list, tuple, set)):
        parts = [str(item) for item in value]
    else:
        parts = [str(value)]
    return [part.strip() for part in parts if part and part.strip()]


def _clean_headers(raw: Any) -> Dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ChannelConfigError("headers webhook harus berupa objek key/value")
    cleaned: Dict[str, str] = {}
    for key, value in list(raw.items())[:20]:
        name = str(key).strip()
        text = str(value).strip()
        if not name or any(ch in name for ch in "\r\n:"):
            raise ChannelConfigError("nama header webhook tidak valid")
        if any(ch in text for ch in "\r\n"):
            raise ChannelConfigError("nilai header webhook tidak boleh berisi baris baru")
        cleaned[name[:80]] = text[:800]
    return cleaned


def validate_config(kind: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    """Return a normalized config dict or raise :class:`ChannelConfigError`."""
    if kind not in KINDS:
        raise ChannelConfigError("Tipe channel tidak dikenal: %s" % kind)
    config = {key: value for key, value in (raw or {}).items() if key in ALLOWED_FIELDS[kind]}

    if kind == "email":
        recipients = _as_list(config.get("to"))
        invalid = [addr for addr in recipients if not EMAIL_RE.match(addr)]
        if invalid:
            raise ChannelConfigError("Alamat email tidak valid: %s" % ", ".join(invalid[:3]))
        if not recipients:
            raise ChannelConfigError("Minimal satu alamat email tujuan")
        from_address = str(config.get("from_address") or settings.smtp_from or settings.smtp_user).strip()
        if not from_address or not EMAIL_RE.match(from_address):
            raise ChannelConfigError("Alamat pengirim email (from_address) belum valid")
        host = str(config.get("smtp_host") or settings.smtp_host).strip()
        if not host:
            raise ChannelConfigError("SMTP_HOST belum diset dan smtp_host kosong")
        try:
            port = int(config.get("smtp_port") or settings.smtp_port)
        except (TypeError, ValueError):
            raise ChannelConfigError("smtp_port harus berupa angka")
        if not 1 <= port <= 65535:
            raise ChannelConfigError("smtp_port di luar rentang")
        config.update(
            {
                "to": recipients,
                "from_address": from_address,
                "smtp_host": host,
                "smtp_port": port,
                "smtp_user": str(config.get("smtp_user") or settings.smtp_user).strip(),
                "smtp_password": str(config.get("smtp_password") or settings.smtp_password),
                "use_starttls": _as_bool(config.get("use_starttls"), settings.smtp_starttls),
                "use_ssl": _as_bool(config.get("use_ssl"), settings.smtp_ssl),
                "subject_prefix": re.sub(
                    r"[\r\n]+", " ", str(config.get("subject_prefix") or "[VulnRadar]")
                ).strip()[:40]
                or "[VulnRadar]",
            }
        )

    elif kind == "webhook":
        url = str(config.get("url") or "").strip()
        if not url:
            raise ChannelConfigError("URL webhook wajib diisi")
        validate_feed_url(url, allow_private=settings.allow_private_feeds)
        config["url"] = url
        config["secret"] = str(config.get("secret") or "")
        config["headers"] = _clean_headers(config.get("headers"))

    elif kind == "slack":
        url = str(config.get("webhook_url") or "").strip()
        if not url:
            raise ChannelConfigError("Webhook URL Slack wajib diisi")
        validate_feed_url(url, allow_private=settings.allow_private_feeds)
        config["webhook_url"] = url
        config["channel"] = str(config.get("channel") or "").strip()[:80]
        config["username"] = str(config.get("username") or "VulnRadar").strip()[:80]

    elif kind == "telegram":
        token = str(config.get("bot_token") or "").strip()
        if len(token) < 10 or any(ch.isspace() for ch in token):
            raise ChannelConfigError("Bot token Telegram tidak valid")
        chat_id = str(config.get("chat_id") or "").strip()
        if not chat_id:
            raise ChannelConfigError("chat_id Telegram wajib diisi")
        config["bot_token"] = token
        config["chat_id"] = chat_id
        thread = config.get("message_thread_id")
        if thread in (None, ""):
            config.pop("message_thread_id", None)
        else:
            try:
                config["message_thread_id"] = int(thread)
            except (TypeError, ValueError):
                raise ChannelConfigError("message_thread_id harus berupa angka")

    return config


def _keep_secrets(kind: str, incoming: Dict[str, Any], existing: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Blank/masked secrets on PATCH mean "keep the stored value"."""
    raw = dict(incoming or {})
    old = existing or {}
    for field in SECRET_FIELDS.get(kind, ()):
        value = raw.get(field)
        if value is None or str(value).strip() == "" or MASK in str(value):
            if old.get(field):
                raw[field] = old[field]
    return raw


def prepare_config(kind: str, raw_config: Optional[Dict[str, Any]], existing: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Validate an incoming config, preserving stored secrets when omitted."""
    raw = dict(raw_config or {})
    if existing:
        raw = _keep_secrets(kind, raw, existing)
    return validate_config(kind, raw)


def mask_config(kind: str, config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Copy of a channel config safe to expose through the API."""
    masked: Dict[str, Any] = {}
    for key, value in (config or {}).items():
        if key in SECRET_FIELDS.get(kind, ()) and value:
            masked[key] = MASK
        else:
            masked[key] = value
    headers = masked.get("headers")
    if isinstance(headers, dict):
        masked["headers"] = {
            name: (MASK if name.lower() in {"authorization", "x-api-key", "x-auth-token"} else value)
            for name, value in headers.items()
        }
    return masked


# --------------------------------------------------------------------------- #
# Item selection and formatting
# --------------------------------------------------------------------------- #


def _allowed_severities(min_severity: str) -> List[str]:
    limit = SEVERITY_ORDER.get(min_severity, SEVERITY_ORDER["info"])
    return [sev for sev, rank in SEVERITY_ORDER.items() if rank <= limit]


def matching_conditions(channel: NotificationChannel) -> list:
    """SQL conditions shared by delivery, counters and the preview test."""
    conditions = [Item.severity.in_(_allowed_severities(channel.min_severity))]
    if channel.kev_only:
        conditions.append(Item.is_kev.is_(True))
    tag_names = [tag.name for tag in channel.tags]
    if tag_names:
        conditions.append(Item.tags.any(Tag.name.in_(tag_names)))
    return conditions


def pending_count(session: Session, channel: NotificationChannel) -> int:
    if not channel.enabled:
        return 0
    conditions = [Item.id > (channel.cursor_item_id or 0)] + matching_conditions(channel)
    return int(session.scalar(select(func.count(Item.id)).where(*conditions)) or 0)


def _max_item_id(session: Session) -> int:
    return int(session.scalar(select(func.max(Item.id))) or 0)


def backfill_cursor(session: Session, hours: int) -> int:
    if hours <= 0:
        return _max_item_id(session)
    cutoff = utcnow() - timedelta(hours=hours)
    first = session.scalar(
        select(func.min(Item.id)).where(
            or_(
                Item.published_at >= cutoff,
                Item.fetched_at >= cutoff,
            )
        )
    )
    return max(0, int(first or 1) - 1)


def _item_link(item: Item) -> str:
    if item.link:
        return item.link
    if settings.public_base_url:
        return "%s/#stream" % settings.public_base_url
    return ""


def _item_dict(item: Item) -> Dict[str, Any]:
    return {
        "id": item.id,
        "title": item.title,
        "link": item.link,
        "summary": truncate(item.summary or "", 600),
        "severity": item.severity,
        "cvss_score": item.cvss_score,
        "is_kev": bool(item.is_kev),
        "cves": sorted({cve.cve_id for cve in item.cves}),
        "tags": [tag.name for tag in item.tags],
        "published_at": iso_z(item.published_at),
        "source": item.feed.name if item.feed else "",
        "category": item.feed.category if item.feed else "",
    }


def _plain_line(item: Item) -> str:
    meta = [SEV_LABEL.get(item.severity, "INFO")]
    if item.cvss_score is not None:
        meta.append("CVSS %.1f" % item.cvss_score)
    if item.is_kev:
        meta.append("KEV")
    if item.feed:
        meta.append(item.feed.name)
    lines = ["[%s] %s" % (" · ".join(meta), item.title)]
    cves = sorted({cve.cve_id for cve in item.cves})
    if cves:
        lines.append("CVE: " + ", ".join(cves[:4]))
    link = _item_link(item)
    if link:
        lines.append(link)
    return "\n".join(lines)


def format_plain(channel: NotificationChannel, items: List[Item]) -> str:
    title = "%s %d item baru" % (
        (channel.config or {}).get("subject_prefix", "[VulnRadar]"),
        len(items),
    )
    blocks = [_plain_line(item) for item in items]
    return title + "\n\n" + "\n\n".join(blocks) + "\n\n— VulnRadar"


def _subject(channel: NotificationChannel, items: List[Item]) -> str:
    prefix = (channel.config or {}).get("subject_prefix", "[VulnRadar]")
    worst = min(
        (item.severity for item in items),
        key=lambda sev: SEVERITY_ORDER.get(sev, 5),
        default="info",
    )
    return "%s %d item baru · %s" % (prefix, len(items), SEV_LABEL.get(worst, "INFO"))


# --------------------------------------------------------------------------- #
# Senders
# --------------------------------------------------------------------------- #


def _send_email(channel: NotificationChannel, items: List[Item], _client=None) -> None:
    config = channel.config or {}
    message = EmailMessage()
    message["Subject"] = _subject(channel, items)
    message["From"] = formataddr(("VulnRadar", config.get("from_address", "")))
    message["To"] = ", ".join(config.get("to", []))
    message.set_content(format_plain(channel, items), charset="utf-8")

    host = config.get("smtp_host") or settings.smtp_host
    port = int(config.get("smtp_port") or settings.smtp_port)
    timeout = min(settings.request_timeout, 30.0)
    if config.get("use_ssl"):
        server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=timeout)
    else:
        server = smtplib.SMTP(host, port, timeout=timeout)
    with server:
        server.ehlo()
        if not config.get("use_ssl") and config.get("use_starttls", True):
            server.starttls()
            server.ehlo()
        user = config.get("smtp_user") or ""
        if user:
            server.login(user, config.get("smtp_password") or "")
        server.send_message(message)


def _webhook_body(channel: NotificationChannel, items: List[Item]) -> str:
    payload = {
        "event": "vulnradar.items",
        "channel": channel.name,
        "generated_at": iso_z(utcnow()),
        "count": len(items),
        "items": [_item_dict(item) for item in items],
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


async def _send_webhook(channel: NotificationChannel, items: List[Item], client: httpx.AsyncClient) -> None:
    config = channel.config or {}
    body = _webhook_body(channel, items)
    headers = {"Content-Type": "application/json; charset=utf-8", **dict(config.get("headers") or {})}
    secret = config.get("secret") or ""
    if secret:
        digest = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["X-VulnRadar-Signature"] = "sha256=" + digest
    response = await client.post(
        config["url"],
        content=body.encode("utf-8"),
        headers=headers,
        timeout=httpx.Timeout(min(settings.request_timeout, 25.0)),
    )
    if response.status_code >= 300:
        raise RuntimeError("webhook HTTP %d" % response.status_code)


def _slack_escape(value: str) -> str:
    return html.escape(value, quote=False)


async def _send_slack(channel: NotificationChannel, items: List[Item], client: httpx.AsyncClient) -> None:
    config = channel.config or {}
    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": "VulnRadar · %d item baru" % len(items)},
        }
    ]
    for item in items:
        tags = [SEV_LABEL.get(item.severity, "INFO")]
        if item.is_kev:
            tags.append("KEV")
        if item.cvss_score is not None:
            tags.append("CVSS %.1f" % item.cvss_score)
        title = _slack_escape(item.title)
        link = _item_link(item)
        headline = "<%s|%s>" % (link, title) if link else title
        cves = ", ".join(sorted({cve.cve_id for cve in item.cves})[:4])
        context = " · ".join(filter(None, [" : ".join(tags), cves, item.feed.name if item.feed else ""]))
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*[%s]* %s\n%s" % (tags[0], headline, context),
                },
            }
        )
    payload = {
        "text": "VulnRadar · %d item baru" % len(items),
        "blocks": blocks[:50],
    }
    if config.get("channel"):
        payload["channel"] = config["channel"]
    if config.get("username"):
        payload["username"] = config["username"]
    response = await client.post(
        config["webhook_url"],
        json=payload,
        headers={"Accept": "application/json"},
        timeout=httpx.Timeout(min(settings.request_timeout, 25.0)),
    )
    if response.status_code >= 300:
        raise RuntimeError("slack HTTP %d: %s" % (response.status_code, response.text[:160]))


def _telegram_html(item: Item) -> str:
    tags = [SEV_LABEL.get(item.severity, "INFO")]
    if item.is_kev:
        tags.append("KEV")
    if item.cvss_score is not None:
        tags.append("CVSS %.1f" % item.cvss_score)
    title = html.escape(item.title)
    link = _item_link(item)
    headline = '<a href="%s">%s</a>' % (html.escape(link), title) if link else title
    meta = []
    cves = ", ".join(sorted({cve.cve_id for cve in item.cves})[:4])
    if cves:
        meta.append(html.escape(cves))
    if item.feed:
        meta.append(html.escape(item.feed.name))
    line = "<b>[%s]</b> %s" % (tags[0], headline)
    if meta:
        line += "\n<blockquote>%s</blockquote>" % " · ".join(meta)
    return line


def _telegram_messages(items: List[Item], limit: int = 3800) -> List[str]:
    chunks: List[str] = []
    current = "<b>VulnRadar</b>"
    for item in items:
        block = "\n\n" + _telegram_html(item)
        if len(current) + len(block) > limit and current:
            chunks.append(current)
            current = "<b>VulnRadar</b>" + block
        else:
            current += block
    if current:
        chunks.append(current)
    return chunks


async def _send_telegram(channel: NotificationChannel, items: List[Item], client: httpx.AsyncClient) -> None:
    config = channel.config or {}
    url = "https://api.telegram.org/bot%s/sendMessage" % config["bot_token"]
    for text in _telegram_messages(items):
        payload: Dict[str, Any] = {
            "chat_id": config["chat_id"],
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if config.get("message_thread_id"):
            payload["message_thread_id"] = config["message_thread_id"]
        response = await client.post(
            url,
            json=payload,
            headers={"Accept": "application/json"},
            timeout=httpx.Timeout(min(settings.request_timeout, 25.0)),
        )
        if response.status_code >= 300:
            raise RuntimeError("telegram HTTP %d: %s" % (response.status_code, response.text[:160]))


SENDERS = {
    "email": _send_email,
    "webhook": _send_webhook,
    "slack": _send_slack,
    "telegram": _send_telegram,
}


async def send_items(channel: NotificationChannel, items: List[Item], client: httpx.AsyncClient) -> None:
    sender = SENDERS.get(channel.kind)
    if sender is None:
        raise ChannelConfigError("Tipe channel tidak didukung: %s" % channel.kind)
    if asyncio.iscoroutinefunction(sender):
        await sender(channel, items, client)
    else:
        # SMTP is blocking; keep the worker's event loop responsive.
        await asyncio.to_thread(sender, channel, items, client)


# --------------------------------------------------------------------------- #
# Delivery
# --------------------------------------------------------------------------- #


def _record(session: Session, channel: NotificationChannel, items: List[Item], status: str, detail: str) -> None:
    session.add(
        NotificationLog(
            channel_id=channel.id,
            item_count=len(items),
            first_item_id=items[0].id if items else None,
            last_item_id=items[-1].id if items else None,
            status=status,
            detail=truncate(detail, 500),
        )
    )


def _load_items(session: Session, channel: NotificationChannel, after_id: int, limit: int, newest_first: bool = False):
    ordering = [Item.id.desc()] if newest_first else [Item.id.asc()]
    conditions = [Item.id > after_id] + matching_conditions(channel)
    return session.scalars(
        select(Item)
        .where(*conditions)
        .options(
            selectinload(Item.cves),
            selectinload(Item.tags),
            joinedload(Item.feed),
        )
        .order_by(*ordering)
        .limit(limit)
    ).all()


async def deliver_channel(
    session: Session,
    channel: NotificationChannel,
    client: httpx.AsyncClient,
    sample: bool = False,
) -> Dict[str, Any]:
    """Send one batch for a channel. Never raises; records the outcome."""
    if sample:
        items = list(
            _load_items(session, channel, after_id=0, limit=TEST_ITEM_LIMIT, newest_first=True)
        )
        items.reverse()
        if not items:
            return {"ok": False, "sent": 0, "detail": "Belum ada item yang cocok dengan filter channel"}
        try:
            await send_items(channel, items, client)
        except Exception as exc:  # noqa: BLE001
            _record(session, channel, items, "test", "%s: %s" % (exc.__class__.__name__, exc))
            session.commit()
            return {"ok": False, "sent": 0, "detail": truncate(str(exc), 300)}
        _record(session, channel, items, "test", "ok")
        session.commit()
        return {"ok": True, "sent": len(items), "detail": "Pesan tes terkirim"}

    items = list(_load_items(session, channel, after_id=channel.cursor_item_id or 0, limit=channel.batch_size or 15))
    if not items:
        return {"ok": True, "sent": 0, "detail": "Tidak ada item baru"}

    try:
        await send_items(channel, items, client)
    except Exception as exc:  # noqa: BLE001
        channel.consecutive_failures = (channel.consecutive_failures or 0) + 1
        channel.last_error = truncate("%s: %s" % (exc.__class__.__name__, exc), 500)
        delay = min(3600, 60 * (2 ** min(channel.consecutive_failures - 1, 6)))
        channel.next_attempt_at = utcnow() + timedelta(seconds=delay)
        _record(session, channel, items, "error", channel.last_error or "error")
        session.commit()
        logger.warning("channel %s gagal: %s", channel.name, channel.last_error)
        return {"ok": False, "sent": 0, "detail": channel.last_error, "retry_in": delay}

    channel.cursor_item_id = items[-1].id
    channel.last_sent_at = utcnow()
    channel.last_error = None
    channel.consecutive_failures = 0
    channel.next_attempt_at = None
    _record(session, channel, items, "sent", "ok")
    session.commit()
    logger.info("channel %s: %d item terkirim", channel.name, len(items))
    return {"ok": True, "sent": len(items), "detail": "Terkirim"}


async def dispatch_pending(client: httpx.AsyncClient) -> List[Dict[str, Any]]:
    """Fan out due channels with a small concurrency limit."""
    if not settings.notify_enabled:
        return []
    now = utcnow()
    with session_scope() as session:
        channel_ids = list(
            session.scalars(
                select(NotificationChannel.id)
                .where(
                    NotificationChannel.enabled.is_(True),
                    or_(
                        NotificationChannel.next_attempt_at.is_(None),
                        NotificationChannel.next_attempt_at <= now,
                    ),
                )
                .order_by(NotificationChannel.id)
            ).all()
        )
    if not channel_ids:
        return []

    semaphore = asyncio.Semaphore(3)

    async def _one(channel_id: int) -> Optional[Dict[str, Any]]:
        async with semaphore:
            try:
                with session_scope() as session:
                    channel = session.get(NotificationChannel, channel_id)
                    if channel is None or not channel.enabled:
                        return None
                    result = await deliver_channel(session, channel, client)
                    result["channel_id"] = channel.id
                    result["channel"] = channel.name
                    return result
            except Exception:  # noqa: BLE001
                logger.exception("notifikasi channel %s error tak terduga", channel_id)
                return None

    results = await asyncio.gather(*(_one(cid) for cid in channel_ids))
    return [item for item in results if item]
