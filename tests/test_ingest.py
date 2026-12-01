import asyncio
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  (register models)
from app.db import Base
from app.ingest import FeedError, fetch_raw, parse_feed, store_entries
from app.models import Feed, Item, ItemCVE, KevEntry
from app.config import settings
from app.utils import utcnow

RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <title>Vendor Security</title>
  <item>
    <title>Critical RCE in Widget (CVE-2024-1234)</title>
    <link>/advisories/1</link>
    <guid>adv-1</guid>
    <pubDate>Mon, 06 May 2024 10:00:00 GMT</pubDate>
    <description><![CDATA[<p>Severity: Critical. CVSS score 9.8</p><script>x()</script>]]></description>
  </item>
  <item>
    <title>Routine update</title>
    <link>https://vendor.example.org/advisories/2</link>
    <guid>adv-2</guid>
    <description>No known issues.</description>
  </item>
</channel></rss>"""


@pytest.fixture()
def session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    db = factory()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


class TestParseFeed:
    def test_parses_entries_and_metadata(self):
        parsed = parse_feed(RSS, "https://vendor.example.org/feed")
        assert parsed.title == "Vendor Security"
        assert len(parsed.entries) == 2
        first = parsed.entries[0]
        assert first.cves == ["CVE-2024-1234"]
        assert "script" not in first.summary.lower()
        assert first.link == "https://vendor.example.org/advisories/1"
        assert first.published_at is not None

        second = parsed.entries[1]
        assert second.link == "https://vendor.example.org/advisories/2"

    def test_rejects_non_feed_payload(self):
        with pytest.raises(FeedError):
            parse_feed(b"<html><body>not a feed</body></html>", "https://vendor.example.org/feed")

    def test_rejects_empty_feed(self):
        empty = b"<?xml version='1.0'?><rss version='2.0'><channel><title>Empty</title></channel></rss>"
        with pytest.raises(FeedError):
            parse_feed(empty, "https://vendor.example.org/feed")


class TestStoreEntries:
    def _feed(self, db: Session) -> Feed:
        feed = Feed(name="Vendor", url="https://vendor.example.org/feed", poll_interval=1800)
        db.add(feed)
        db.commit()
        return feed

    def test_inserts_items_and_cves(self, session):
        feed = self._feed(session)
        parsed = parse_feed(RSS, feed.url)

        assert store_entries(session, feed, parsed) == 2
        session.commit()

        items = session.scalars(select(Item).order_by(Item.id)).all()
        assert [item.title for item in items] == [
            "Critical RCE in Widget (CVE-2024-1234)",
            "Routine update",
        ]
        assert items[0].severity == "critical"
        assert items[0].cvss_score == 9.8
        assert items[0].is_kev is False
        assert items[1].severity == "info"
        assert items[0].published_at.tzinfo is None  # SQLite stores naive UTC

        cves = session.scalars(select(ItemCVE).where(ItemCVE.item_id == items[0].id)).all()
        assert [cve.cve_id for cve in cves] == ["CVE-2024-1234"]

    def test_deduplicates_repeated_sync(self, session):
        feed = self._feed(session)
        parsed = parse_feed(RSS, feed.url)

        assert store_entries(session, feed, parsed) == 2
        session.commit()
        assert store_entries(session, feed, parsed) == 0
        session.commit()

        assert session.scalar(select(Item.id).limit(1)) is not None
        assert len(session.scalars(select(Item)).all()) == 2

    def test_kev_cross_reference_flags_items(self, session):
        feed = self._feed(session)
        session.add(
            KevEntry(
                cve_id="CVE-2024-1234",
                vendor="Vendor",
                product="Widget",
                name="Widget RCE",
                date_added=utcnow(),
            )
        )
        session.commit()

        parsed = parse_feed(RSS, feed.url)
        store_entries(session, feed, parsed)
        session.commit()

        flagged = session.scalar(select(Item).where(Item.is_kev.is_(True)))
        assert flagged is not None
        assert flagged.severity in {"critical", "high"}


class TestFetchRaw:
    def _run(self, handler, **kwargs):
        async def scenario():
            transport = httpx.MockTransport(handler)
            async with httpx.AsyncClient(transport=transport) as client:
                return await fetch_raw(client, "https://vendor.example.org/feed", **kwargs)

        return asyncio.run(scenario())

    def test_handles_not_modified(self):
        def handler(request):
            assert request.headers["If-None-Match"] == '"v1"'
            return httpx.Response(304)

        outcome = self._run(handler, etag='"v1"')
        assert outcome.not_modified is True
        assert outcome.etag == '"v1"'

    def test_rejects_oversized_payload(self):
        def handler(request):
            return httpx.Response(200, content=b"x" * 2048)

        with pytest.raises(FeedError):
            self._run(handler, max_bytes=1024)

    def test_rejects_http_errors(self):
        def handler(request):
            return httpx.Response(503)

        with pytest.raises(FeedError):
            self._run(handler)


class TestSchedule:
    def test_backoff_grows_with_failures(self):
        from app.ingest import _schedule

        feed = Feed(name="f", url="https://vendor.example.org/feed", poll_interval=1800)
        feed.consecutive_failures = 1
        first = _schedule(feed, success=False) - utcnow()
        feed.consecutive_failures = 3
        third = _schedule(feed, success=False) - utcnow()

        assert third > first
        assert first >= timedelta(seconds=299)
        assert third <= timedelta(seconds=1801)


class TestClientFactory:
    def test_client_builds_despite_hostile_no_proxy(self, monkeypatch):
        from app.ingest import make_async_client

        monkeypatch.setenv(
            "NO_PROXY", "localhost,.localhost,127.0.0.1,127.0.0.0/8,[::1],::1"
        )
        monkeypatch.setenv("no_proxy", "localhost,.localhost,127.0.0.1,127.0.0.0/8,[::1],::1")

        client = make_async_client()
        try:
            assert client.follow_redirects is True
            assert client.headers["user-agent"] == settings.user_agent
        finally:
            asyncio.run(client.aclose())
