"""SQLAlchemy models for feeds, items, tags, KEV catalog and notification channels."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Tag(Base):
    __tablename__ = "tags"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(48), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


item_tags = Table(
    "item_tags",
    Base.metadata,
    Column("item_id", ForeignKey("items.id", ondelete="CASCADE"), primary_key=True),
    Column("tag_id", ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True),
    Index("ix_item_tags_tag", "tag_id"),
)


notification_channel_tags = Table(
    "notification_channel_tags",
    Base.metadata,
    Column("channel_id", ForeignKey("notification_channels.id", ondelete="CASCADE"), primary_key=True),
    Column("tag_id", ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True),
)


class Feed(Base):
    __tablename__ = "feeds"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    url: Mapped[str] = mapped_column(String(1000), nullable=False, unique=True)
    category: Mapped[str] = mapped_column(String(40), nullable=False, default="vendor")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    poll_interval: Mapped[int] = mapped_column(Integer, nullable=False, default=1800)

    etag: Mapped[Optional[str]] = mapped_column(String(400))
    last_modified: Mapped[Optional[str]] = mapped_column(String(200))
    last_fetch_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    next_fetch_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True)
    refresh_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    last_status: Mapped[str] = mapped_column(String(20), nullable=False, default="never")
    last_error: Mapped[Optional[str]] = mapped_column(Text)
    last_item_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    items: Mapped[List["Item"]] = relationship(
        back_populates="feed", cascade="all, delete-orphan", passive_deletes=True
    )


class Item(Base):
    __tablename__ = "items"
    __table_args__ = (
        UniqueConstraint("feed_id", "item_key", name="uq_items_feed_key"),
        Index("ix_items_published", "published_at"),
        Index("ix_items_severity", "severity"),
        Index("ix_items_kev", "is_kev"),
        Index("ix_items_feed_published", "feed_id", "published_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    feed_id: Mapped[int] = mapped_column(
        ForeignKey("feeds.id", ondelete="CASCADE"), nullable=False, index=True
    )
    item_key: Mapped[str] = mapped_column(String(64), nullable=False)

    title: Mapped[str] = mapped_column(Text, nullable=False)
    link: Mapped[Optional[str]] = mapped_column(Text)
    summary: Mapped[Optional[str]] = mapped_column(Text)
    author: Mapped[Optional[str]] = mapped_column(String(300))
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    severity: Mapped[str] = mapped_column(String(12), nullable=False, default="info")
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    feed: Mapped[Feed] = relationship(back_populates="items")
    cves: Mapped[List["ItemCVE"]] = relationship(
        back_populates="item", cascade="all, delete-orphan", passive_deletes=True,
        lazy="selectin",
    )
    tags: Mapped[List[Tag]] = relationship(
        secondary=item_tags, lazy="selectin", order_by="Tag.name"
    )


class ItemCVE(Base):
    __tablename__ = "item_cves"
    __table_args__ = (
        UniqueConstraint("item_id", "cve_id", name="uq_item_cve"),
        Index("ix_item_cves_cve", "cve_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    item_id: Mapped[int] = mapped_column(
        ForeignKey("items.id", ondelete="CASCADE"), nullable=False
    )
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)

    item: Mapped[Item] = relationship(back_populates="cves")


class KevEntry(Base):
    __tablename__ = "kev_entries"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(300))
    product: Mapped[Optional[str]] = mapped_column(String(300))
    name: Mapped[Optional[str]] = mapped_column(Text)
    description: Mapped[Optional[str]] = mapped_column(Text)
    required_action: Mapped[Optional[str]] = mapped_column(Text)
    date_added: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    due_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    known_ransomware: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    notes: Mapped[Optional[str]] = mapped_column(Text)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AppMeta(Base):
    __tablename__ = "app_meta"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)


class NotificationChannel(Base):
    __tablename__ = "notification_channels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False, default="webhook")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    min_severity: Mapped[str] = mapped_column(String(12), nullable=False, default="info")
    kev_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    batch_size: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    cursor_item_id: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[Optional[str]] = mapped_column(Text)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    tags: Mapped[List[Tag]] = relationship(
        secondary=notification_channel_tags, lazy="selectin", order_by="Tag.name"
    )


class NotificationLog(Base):
    __tablename__ = "notification_logs"
    __table_args__ = (
        Index("ix_notification_logs_channel_created", "channel_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel_id: Mapped[int] = mapped_column(
        ForeignKey("notification_channels.id", ondelete="CASCADE"), nullable=False
    )
    item_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_item_id: Mapped[Optional[int]] = mapped_column(Integer)
    last_item_id: Mapped[Optional[int]] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="sent")
    detail: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
