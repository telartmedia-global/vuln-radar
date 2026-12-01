"""Tagging and notification-channel coverage."""

import asyncio
import py_compile
from pathlib import Path
from uuid import uuid4

from app import notify
from app.db import session_scope
from app.models import Item
from app.utils import normalize_tag, normalize_tags, utcnow


def _create_feed(client, name="Notify Feed"):
    suffix = uuid4().hex[:8]
    response = client.post(
        "/api/feeds",
        json={
            "name": name,
            "url": f"https://1.1.1.1/notify-{suffix}.xml",
            "category": "vendor",
            "interval_minutes": 60,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _seed_item(client, feed_id, title, severity="critical", is_kev=False, tags=None):
    suffix = uuid4().hex[:8]
    with session_scope() as session:
        item = Item(
            feed_id=feed_id,
            item_key=f"notify-{suffix}",
            title=title,
            summary="Seeded for notification tests",
            link="https://1.1.1.1/advisory",
            published_at=utcnow(),
            fetched_at=utcnow(),
            severity=severity,
            is_kev=is_kev,
        )
        session.add(item)
        session.flush()
        item_id = item.id
    if tags:
        response = client.put(f"/api/items/{item_id}/tags", json={"tags": tags})
        assert response.status_code == 200, response.text
    return item_id


class TestTagNormalization:
    def test_normalize_single_tag(self):
        assert normalize_tag("  Ransomware  ") == "ransomware"
        assert normalize_tag("Vendor: Fortinet") == "vendor:fortinet"
        assert normalize_tag("Prioritas  1") == "prioritas-1"
        assert normalize_tag("!!!") == ""
        assert normalize_tag(None) == ""
        assert len(normalize_tag("a" * 90)) == 48

    def test_normalize_multiple_tags_deduplicates(self):
        assert normalize_tags(["Critical", "critical ", "RCE", "", None]) == [
            "critical",
            "rce",
        ]
        assert normalize_tags(None) == []


class TestTagsApi:
    def test_item_tag_replace_and_filter(self, client):
        feed = _create_feed(client)
        item_id = _seed_item(client, feed["id"], "Tagged advisory")

        updated = client.put(
            f"/api/items/{item_id}/tags",
            json={"tags": ["Prioritas 1", "vendor:acme", "prioritas-1"]},
        )
        assert updated.status_code == 200
        assert updated.json()["tags"] == ["prioritas-1", "vendor:acme"]

        listed = client.get("/api/items", params={"tag": "prioritas-1"}).json()
        assert any(item["id"] == item_id for item in listed["items"])
        assert all("prioritas-1" in item["tags"] for item in listed["items"])

        # q also matches label names.
        by_query = client.get("/api/items", params={"q": "vendor:acme"}).json()
        assert any(item["id"] == item_id for item in by_query["items"])

        suggestions = {tag["name"]: tag for tag in client.get("/api/tags").json()["tags"]}
        assert suggestions["prioritas-1"]["item_count"] >= 1

        assert client.put("/api/items/999999/tags", json={"tags": ["x"]}).status_code == 404

    def test_bulk_tag_add_remove_clear(self, client):
        feed = _create_feed(client)
        marker = f"bulk-{uuid4().hex[:6]}"
        first = _seed_item(client, feed["id"], f"{marker} alpha")
        second = _seed_item(client, feed["id"], f"{marker} beta", severity="high")

        added = client.post(
            "/api/tags/bulk",
            json={"action": "add", "tags": ["massal", marker], "q": marker},
        )
        assert added.status_code == 200, added.text
        assert added.json()["matched"] >= 2
        assert added.json()["changed"] >= 2

        for item_id in (first, second):
            detail = client.get(f"/api/items/{item_id}").json()
            assert "massal" in detail["tags"]

        removed = client.post(
            "/api/tags/bulk",
            json={"action": "remove", "tags": ["massal"], "q": marker},
        )
        assert removed.status_code == 200
        assert removed.json()["changed"] >= 2
        assert "massal" not in client.get(f"/api/items/{first}").json()["tags"]

        cleared = client.post(
            "/api/tags/bulk",
            json={"action": "clear", "ids": [first, second]},
        )
        assert cleared.status_code == 200
        assert client.get(f"/api/items/{first}").json()["tags"] == []

        empty = client.post("/api/tags/bulk", json={"action": "add", "tags": []})
        assert empty.status_code == 400

        unfiltered = client.post(
            "/api/tags/bulk", json={"action": "clear"}
        )
        assert unfiltered.status_code == 400

    def test_bulk_tag_respects_severity_filter(self, client):
        feed = _create_feed(client)
        marker = f"sev-{uuid4().hex[:6]}"
        critical = _seed_item(client, feed["id"], f"{marker} critical")
        info = _seed_item(client, feed["id"], f"{marker} info", severity="info")

        result = client.post(
            "/api/tags/bulk",
            json={
                "action": "add",
                "tags": ["only-critical"],
                "q": marker,
                "severity": "critical",
            },
        )
        assert result.status_code == 200
        assert "only-critical" in client.get(f"/api/items/{critical}").json()["tags"]
        assert "only-critical" not in client.get(f"/api/items/{info}").json()["tags"]


class TestChannelsApi:
    def test_create_all_kinds_masks_secrets_and_filters(self, client):
        email = client.post(
            "/api/channels",
            json={
                "name": "SOC Email",
                "kind": "email",
                "config": {
                    "to": "soc@example.org",
                    "from_address": "vulnradar@example.org",
                    "smtp_host": "smtp.example.org",
                    "smtp_password": "super-secret",
                    "subject_prefix": "[SOC]\r\nX-Injected: 1",
                },
            },
        )
        assert email.status_code == 201, email.text
        assert email.json()["config"]["smtp_password"] == "••••••"
        assert "\n" not in email.json()["config"]["subject_prefix"]

        webhook = client.post(
            "/api/channels",
            json={
                "name": "SOC Webhook",
                "kind": "webhook",
                "min_severity": "high",
                "tags": ["Prioritas 1"],
                "config": {"url": "https://1.1.1.1/hooks/soc", "secret": "hmac-secret"},
            },
        )
        assert webhook.status_code == 201, webhook.text
        body = webhook.json()
        assert body["config"]["secret"] == "••••••"
        assert body["tags"] == ["prioritas-1"]
        assert body["pending"] == 0

        slack = client.post(
            "/api/channels",
            json={
                "name": "SOC Slack",
                "kind": "slack",
                "config": {"webhook_url": "https://hooks.slack.com/services/T/B/X"},
            },
        )
        assert slack.status_code == 201, slack.text
        assert slack.json()["config"]["webhook_url"] == "••••••"

        telegram = client.post(
            "/api/channels",
            json={
                "name": "SOC Telegram",
                "kind": "telegram",
                "config": {"bot_token": "123456:ABCDEFGHIJK", "chat_id": "-1001234567890"},
            },
        )
        assert telegram.status_code == 201, telegram.text
        assert telegram.json()["config"]["bot_token"] == "••••••"
        assert telegram.json()["config"]["chat_id"] == "-1001234567890"

        listed = client.get("/api/channels").json()
        assert listed["notify_enabled"] is True
        assert listed["stats"]["total"] >= 4

    def test_invalid_configs_rejected(self, client):
        unsafe = client.post(
            "/api/channels",
            json={"name": "Local", "kind": "webhook", "config": {"url": "http://127.0.0.1/hook"}},
        )
        assert unsafe.status_code == 400

        bad_email = client.post(
            "/api/channels",
            json={"name": "Bad", "kind": "email", "config": {"to": "not-an-email"}},
        )
        assert bad_email.status_code == 400

        bad_token = client.post(
            "/api/channels",
            json={"name": "Bad TG", "kind": "telegram", "config": {"bot_token": "x", "chat_id": "1"}},
        )
        assert bad_token.status_code == 400

    def test_patch_preserves_masked_secret_and_delete(self, client):
        created = client.post(
            "/api/channels",
            json={
                "name": "Patch Me",
                "kind": "webhook",
                "config": {"url": "https://1.1.1.1/hooks/patch", "secret": "keep-me"},
            },
        ).json()

        updated = client.patch(
            f"/api/channels/{created['id']}",
            json={
                "name": "Patched",
                "enabled": False,
                "config": {"url": "https://1.1.1.1/hooks/patch", "secret": "••••••"},
            },
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["name"] == "Patched"
        assert updated.json()["enabled"] is False

        with session_scope() as session:
            from app.models import NotificationChannel

            stored = session.get(NotificationChannel, created["id"])
            assert stored.config["secret"] == "keep-me"

        assert client.delete(f"/api/channels/{created['id']}").status_code == 204
        assert client.delete(f"/api/channels/{created['id']}").status_code == 404

    def test_test_send_and_delivery_cursor(self, client, monkeypatch):
        sent = []

        async def fake_send(channel, items, http_client):
            sent.append([item.id for item in items])

        monkeypatch.setattr(notify, "send_items", fake_send)

        created = client.post(
            "/api/channels",
            json={
                "name": "Cursor Channel",
                "kind": "webhook",
                "min_severity": "critical",
                "tags": ["cursor-test"],
                "config": {"url": "https://1.1.1.1/hooks/cursor"},
            },
        ).json()
        assert created["cursor_item_id"] >= 0

        feed = _create_feed(client)
        item_id = _seed_item(
            client, feed["id"], "Cursor delivery advisory", tags=["cursor-test"]
        )

        tested = client.post(f"/api/channels/{created['id']}/test")
        assert tested.status_code == 200, tested.text
        assert tested.json()["sent"] >= 1
        assert sent and item_id in sent[-1]

        # A sample send must not advance the cursor.
        with session_scope() as session:
            from app.models import NotificationChannel

            channel = session.get(NotificationChannel, created["id"])
            assert channel.cursor_item_id == created["cursor_item_id"]
            result = asyncio.run(notify.deliver_channel(session, channel, None))
            assert result["ok"] is True
            assert result["sent"] >= 1
            assert channel.cursor_item_id == item_id
            again = asyncio.run(notify.deliver_channel(session, channel, None))
            assert again["sent"] == 0

        logs = client.get(f"/api/channels/{created['id']}/logs").json()["logs"]
        assert any(row["status"] == "test" for row in logs)
        assert any(row["status"] == "sent" for row in logs)

    def test_failure_sets_backoff(self, client, monkeypatch):
        async def failing_send(channel, items, http_client):
            raise RuntimeError("boom")

        monkeypatch.setattr(notify, "send_items", failing_send)

        created = client.post(
            "/api/channels",
            json={
                "name": "Failing Channel",
                "kind": "webhook",
                "config": {"url": "https://1.1.1.1/hooks/failing"},
            },
        ).json()
        feed = _create_feed(client)
        _seed_item(client, feed["id"], "Will fail")

        with session_scope() as session:
            from app.models import NotificationChannel

            channel = session.get(NotificationChannel, created["id"])
            result = asyncio.run(notify.deliver_channel(session, channel, None))
            assert result["ok"] is False
            assert channel.consecutive_failures == 1
            assert channel.next_attempt_at is not None
            assert channel.cursor_item_id == created["cursor_item_id"]

        logs = client.get(f"/api/channels/{created['id']}/logs").json()["logs"]
        assert logs[0]["status"] == "error"
        assert "boom" in logs[0]["detail"]


class TestModuleHealth:
    def test_all_app_modules_compile(self):
        root = Path(__file__).resolve().parents[1] / "app"
        for path in root.rglob("*.py"):
            py_compile.compile(str(path), doraise=True)
