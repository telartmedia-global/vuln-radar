"""Pure helpers: text cleanup, CVE extraction, severity inference, time."""

from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timezone
from typing import Optional, Tuple

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CVSS_PATTERNS = (
    re.compile(
        r"CVSS\s*(?:base\s*)?(?:score|rating)\s*(?:of|:|=)?\s*(\d{1,2}(?:\.\d)?)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:base\s*)?(?:score|rating)\s*(?:of|:|=)?\s*(\d{1,2}(?:\.\d)?)\s*(?:CVSS|\(CVSS)",
        re.IGNORECASE,
    ),
    re.compile(
        r"CVSS\s*v?\d(?:\.\d)?\s*[:=]\s*(\d{1,2}(?:\.\d)?)",
        re.IGNORECASE,
    ),
    re.compile(r"(\d{1,2}(?:\.\d)?)\s*(?:CVSS|base score)", re.IGNORECASE),
    re.compile(r"base score\s*(?:of|:|=)\s*(\d{1,2}(?:\.\d)?)", re.IGNORECASE),
)
SEVERITY_LABEL_RE = re.compile(
    r"(?:severity|risk(?: level)?|rated)\s*[:=]?\s*(critical|high|medium|moderate|low|important)",
    re.IGNORECASE,
)
SEVERITY_WORDS = (
    ("low", re.compile(r"\b(less critical|low[- ]severity|low-risk|low risk)\b", re.IGNORECASE)),
    ("medium", re.compile(r"\b(moderately critical|medium[- ]severity|moderate[- ]severity|medium-risk|medium risk)\b", re.IGNORECASE)),
    ("high", re.compile(r"\b(highly critical|high[- ]severity|high-risk|high risk|important|severe)\b", re.IGNORECASE)),
    ("critical", re.compile(r"\b(critical[- ]severity|critical)\b", re.IGNORECASE)),
    ("medium", re.compile(r"\b(moderate|medium)\b", re.IGNORECASE)),
    ("low", re.compile(r"\blow\b", re.IGNORECASE)),
)
LABEL_MAP = {
    "critical": "critical",
    "high": "high",
    "important": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
}
TAG_RE = re.compile(r"<[^>]+>")
SCRIPT_RE = re.compile(r"<(script|style)\b.*?</\1>", re.IGNORECASE | re.DOTALL)
WS_RE = re.compile(r"\s+")
TAG_STRIP_RE = re.compile(r"[^a-z0-9._:-]+")
TAG_DASHES_RE = re.compile(r"-{2,}")
MAX_TAG_LENGTH = 48
MAX_TAGS_PER_ITEM = 12

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def iso_z(value: Optional[datetime]) -> Optional[str]:
    value = as_utc(value)
    if value is None:
        return None
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return as_utc(datetime.fromisoformat(text))
    except ValueError:
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"):
            try:
                return as_utc(datetime.strptime(text, fmt))
            except ValueError:
                continue
    return None


def strip_html(raw: Optional[str], limit: int = 2400) -> str:
    """Turn an RSS summary into a compact, plain-text preview."""
    if not raw:
        return ""
    text = SCRIPT_RE.sub(" ", raw)
    text = TAG_RE.sub(" ", text)
    text = html.unescape(text)
    text = text.replace("\u00a0", " ")
    text = WS_RE.sub(" ", text).strip()
    if len(text) > limit:
        cut = text[:limit].rsplit(" ", 1)[0].rstrip(" ,.;:-")
        text = cut + "\u2026"
    return text


def clean_title(raw: Optional[str], limit: int = 500) -> str:
    text = strip_html(raw, limit=limit).strip()
    return text or "(untitled)"


def extract_cves(text: str) -> list[str]:
    seen: dict[str, None] = {}
    for match in CVE_RE.findall(text or ""):
        seen.setdefault(match.upper(), None)
    return list(seen.keys())


def _parse_cvss(text: str) -> Optional[float]:
    for pattern in CVSS_PATTERNS:
        for match in pattern.finditer(text or ""):
            try:
                score = float(match.group(1))
            except (TypeError, ValueError):
                continue
            if 0.0 <= score <= 10.0:
                return round(score, 1)
    return None


def _severity_from_score(score: Optional[float]) -> Optional[str]:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def infer_severity(text: str, is_kev: bool = False) -> Tuple[str, Optional[float]]:
    score = _parse_cvss(text)
    severity = _severity_from_score(score)
    if severity is None:
        label = SEVERITY_LABEL_RE.search(text or "")
        if label:
            severity = LABEL_MAP.get(label.group(1).lower())
    if severity is None:
        severity = "info"
        for label, pattern in SEVERITY_WORDS:
            if pattern.search(text or ""):
                severity = label
                break
    if is_kev and SEVERITY_ORDER.get(severity, 4) > SEVERITY_ORDER["high"]:
        severity = "high"
    return severity, score


def make_item_key(*parts: Optional[str]) -> str:
    basis = "\x1f".join((part or "").strip() for part in parts)
    return hashlib.sha256(basis.encode("utf-8", "ignore")).hexdigest()


def truncate(value: Optional[str], limit: int) -> Optional[str]:
    if value is None:
        return None
    value = value.strip()
    return value if len(value) <= limit else value[: limit - 1].rstrip() + "\u2026"


def normalize_tag(raw: Optional[str]) -> str:
    """Normalize a label into a stable, slug-like tag name.

    Tags are compared case-insensitively, so ``Ransomware`` and ``ransomware``
    are the same label. Spaces become dashes; other unsafe characters are
    dropped so tags stay safe inside URLs and notification filters.
    """
    text = (raw or "").strip().lower()
    text = re.sub(r"\s*:\s*", ":", text)
    text = WS_RE.sub("-", text)
    text = TAG_STRIP_RE.sub("-", text)
    text = TAG_DASHES_RE.sub("-", text).strip("-._:")
    return text[:MAX_TAG_LENGTH].strip("-._:")


def normalize_tags(values: Optional[list]) -> list[str]:
    """Deduplicate and normalize a list of raw labels, preserving order."""
    seen: dict[str, None] = {}
    for raw in values or []:
        tag = normalize_tag(raw)
        if tag:
            seen.setdefault(tag, None)
        if len(seen) >= MAX_TAGS_PER_ITEM:
            break
    return list(seen.keys())
