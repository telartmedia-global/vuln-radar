"""Request/response schemas for write operations."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator

CATEGORY_PATTERN = r"^[a-z][a-z0-9_-]{1,39}$"
SEVERITY_PATTERN = r"^(critical|high|medium|low|info)$"
CHANNEL_KINDS = ("email", "webhook", "slack", "telegram")


class FeedCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    url: str = Field(min_length=8, max_length=1000)
    category: str = Field(default="vendor", pattern=CATEGORY_PATTERN)
    interval_minutes: int = Field(default=30, ge=5, le=1440)
    enabled: bool = True

    @field_validator("name", "url")
    @classmethod
    def _strip(cls, value: str) -> str:
        return value.strip()

    @field_validator("category")
    @classmethod
    def _category(cls, value: str) -> str:
        return value.strip().lower()


class FeedUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    url: Optional[str] = Field(default=None, min_length=8, max_length=1000)
    category: Optional[str] = Field(default=None, pattern=CATEGORY_PATTERN)
    interval_minutes: Optional[int] = Field(default=None, ge=5, le=1440)
    enabled: Optional[bool] = None

    @field_validator("name", "url")
    @classmethod
    def _strip(cls, value: Optional[str]) -> Optional[str]:
        return value.strip() if value is not None else value

    @field_validator("category")
    @classmethod
    def _category(cls, value: Optional[str]) -> Optional[str]:
        return value.strip().lower() if value is not None else value


class PreviewRequest(BaseModel):
    url: str = Field(min_length=8, max_length=1000)


class TagBulkRequest(BaseModel):
    """Bulk tag mutation over a search result set (or an explicit id list)."""

    action: Literal["add", "remove", "clear"] = "add"
    tags: List[str] = Field(default_factory=list)
    q: Optional[str] = None
    severity: Optional[str] = None
    feed_id: Optional[int] = None
    kev: Optional[bool] = None
    tag: Optional[str] = None
    since_hours: int = Field(default=0, ge=0, le=24 * 365)
    ids: List[int] = Field(default_factory=list)


class ItemTagsUpdate(BaseModel):
    tags: List[str] = Field(default_factory=list)


class ChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: Literal["email", "webhook", "slack", "telegram"] = "webhook"
    enabled: bool = True
    min_severity: str = Field(default="info", pattern=SEVERITY_PATTERN)
    kev_only: bool = False
    batch_size: int = Field(default=15, ge=1, le=50)
    tags: List[str] = Field(default_factory=list)
    config: Dict[str, Any] = Field(default_factory=dict)
    backfill_hours: int = Field(default=0, ge=0, le=24 * 30)

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        return value.strip()


class ChannelUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    kind: Optional[Literal["email", "webhook", "slack", "telegram"]] = None
    enabled: Optional[bool] = None
    min_severity: Optional[str] = Field(default=None, pattern=SEVERITY_PATTERN)
    kev_only: Optional[bool] = None
    batch_size: Optional[int] = Field(default=None, ge=1, le=50)
    tags: Optional[List[str]] = None
    config: Optional[Dict[str, Any]] = None

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: Optional[str]) -> Optional[str]:
        return value.strip() if value is not None else value
