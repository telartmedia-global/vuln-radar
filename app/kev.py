"""CISA Known Exploited Vulnerabilities catalog sync and cross-referencing."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from typing import Dict, List

import httpx
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .db import set_meta
from .ingest import fetch_raw
from .models import Item, ItemCVE, KevEntry
from .security import validate_feed_url
from .utils import iso_z, parse_iso, truncate, utcnow
from .config import settings

logger = logging.getLogger("vulnradar.kev")

KEV_URL = os.getenv(
    "KEV_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
KEV_MAX_BYTES = 20 * 1024 * 1024


def _as_bool_ransomware(value: str) -> bool:
    return (value or "").strip().lower().startswith("known")


def parse_catalog(payload: dict) -> List[Dict]:
    rows = payload.get("vulnerabilities") or []
    result = []
    for raw in rows:
        cve_id = (raw.get("cveID") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        result.append(
            {
                "cve_id": cve_id,
                "vendor": truncate(raw.get("vendorProject"), 300),
                "product": truncate(raw.get("product"), 300),
                "name": truncate(raw.get("vulnerabilityName"), 1000),
                "description": truncate(raw.get("shortDescription"), 4000),
                "required_action": truncate(raw.get("requiredAction"), 2000),
                "date_added": parse_iso(raw.get("dateAdded")),
                "due_date": parse_iso(raw.get("dueDate")),
                "known_ransomware": _as_bool_ransomware(
                    raw.get("knownRansomwareCampaignUse", "")
                ),
                "notes": truncate(raw.get("notes"), 2000),
            }
        )
    if not result:
        raise ValueError("katalog KEV kosong atau formatnya berubah")
    return result


def _mark_items(session: Session, cve_ids: List[str]) -> int:
    marked = 0
    for start in range(0, len(cve_ids), 400):
        chunk = cve_ids[start : start + 400]
        item_ids = select(ItemCVE.item_id).where(ItemCVE.cve_id.in_(chunk))
        result = session.execute(
            update(Item)
            .where(Item.id.in_(item_ids), Item.is_kev.is_(False))
            .values(is_kev=True)
        )
        marked += result.rowcount or 0
    return marked


async def sync_kev(session: Session, client: httpx.AsyncClient) -> dict:
    """Download the CISA KEV JSON catalog, upsert it and flag matching items."""
    validate_feed_url(KEV_URL, allow_private=settings.allow_private_feeds)
    outcome = await fetch_raw(client, KEV_URL, max_bytes=KEV_MAX_BYTES)
    if outcome.not_modified:
        return {"total": 0, "marked_items": 0, "removed": 0, "not_modified": True}
    text = outcome.content.decode("utf-8-sig", errors="replace")
    payload = json.loads(text)
    rows = parse_catalog(payload)

    existing = {
        row.cve_id: row
        for row in session.scalars(select(KevEntry)).all()
    }
    incoming = set()
    for data in rows:
        cve_id = data["cve_id"]
        incoming.add(cve_id)
        row = existing.get(cve_id)
        if row is None:
            session.add(KevEntry(**data, synced_at=utcnow()))
        else:
            for key, value in data.items():
                setattr(row, key, value)
            row.synced_at = utcnow()

    stale = set(existing) - incoming
    if stale:
        session.execute(delete(KevEntry).where(KevEntry.cve_id.in_(list(stale))))

    session.flush()
    marked = _mark_items(session, list(incoming))
    session.flush()
    set_meta(session, "kev_last_sync", iso_z(utcnow()) or "")
    set_meta(session, "kev_count", str(len(incoming)))
    set_meta(session, "kev_catalog_version", str(payload.get("catalogVersion", "")))
    session.commit()

    logger.info(
        "KEV sync: %d CVE, %d item ditandai, %d dihapus", len(incoming), marked, len(stale)
    )
    return {
        "total": len(incoming),
        "marked_items": marked,
        "removed": len(stale),
        "not_modified": False,
        "catalog_version": payload.get("catalogVersion"),
        "released": payload.get("dateReleased"),
    }


def kev_due(session: Session, hours: int) -> bool:
    from .db import get_meta

    last = parse_iso(get_meta(session, "kev_last_sync"))
    if last is None:
        return True
    age = utcnow() - last
    return age.total_seconds() >= hours * 3600
