from datetime import timedelta
from uuid import uuid4

from app.db import session_scope
from app.models import Item, ItemCVE, KevEntry
from app.utils import utcnow


def _create_feed(client, url, name="Test Feed"):
    response = client.post(
        "/api/feeds",
        json={"name": name, "url": url, "category": "vendor", "interval_minutes": 60},
    )
    assert response.status_code == 201, response.text
    return response.json()


class TestPages:
    def test_healthz(self, client):
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_dashboard_and_security_headers(self, client):
        response = client.get("/")
        assert response.status_code == 200
        assert "VulnRadar" in response.text
        csp = response.headers["content-security-policy"]
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"


class TestFeedCrud:
    def test_create_list_update_delete(self, client):
        created = _create_feed(client, "https://1.1.1.1/crud.xml", name="CRUD Feed")
        feed_id = created["id"]
        assert created["health"] == "never"
        assert created["poll_interval"] == 3600

        listed = client.get("/api/feeds").json()["feeds"]
        assert any(feed["id"] == feed_id for feed in listed)

        updated = client.patch(
            f"/api/feeds/{feed_id}", json={"name": "Renamed", "enabled": False}
        )
        assert updated.status_code == 200
        assert updated.json()["name"] == "Renamed"
        assert updated.json()["enabled"] is False
        assert updated.json()["health"] == "paused"

        queued = client.post(f"/api/feeds/{feed_id}/fetch")
        assert queued.status_code == 200
        assert queued.json()["queued"] is True

        assert client.delete(f"/api/feeds/{feed_id}").status_code == 204
        assert client.delete(f"/api/feeds/{feed_id}").status_code == 404

    def test_duplicate_and_unsafe_urls_rejected(self, client):
        _create_feed(client, "https://1.1.1.1/dup.xml")
        duplicate = client.post(
            "/api/feeds", json={"name": "Dup", "url": "https://1.1.1.1/dup.xml"}
        )
        assert duplicate.status_code == 409

        unsafe = client.post(
            "/api/feeds", json={"name": "Local", "url": "http://127.0.0.1/rss"}
        )
        assert unsafe.status_code == 400

        bad_scheme = client.post(
            "/api/feeds", json={"name": "FTP", "url": "ftp://example.org/rss"}
        )
        assert bad_scheme.status_code == 400

    def test_validation_errors(self, client):
        response = client.post(
            "/api/feeds", json={"name": "", "url": "https://1.1.1.1/rss"}
        )
        assert response.status_code == 422

        response = client.post(
            "/api/feeds", json={"name": "x", "url": "https://1.1.1.1/rss", "interval_minutes": 1}
        )
        assert response.status_code == 422

    def test_preview_rejects_private_url(self, client):
        response = client.post("/api/feeds/preview", json={"url": "http://169.254.169.254/"})
        assert response.status_code == 400


class TestItems:
    def _seed_items(self, client):
        suffix = uuid4().hex[:8]
        feed = _create_feed(client, f"https://1.1.1.1/items-{suffix}.xml", name="Items Feed")
        now = utcnow()
        with session_scope() as session:
            critical = Item(
                feed_id=feed["id"],
                item_key=f"test-critical-{suffix}",
                title="Critical RCE in Widget CVE-2025-4242",
                link="https://1.1.1.1/advisory/1",
                summary="Remote code execution, CVSS 9.8",
                published_at=now,
                fetched_at=now,
                severity="critical",
                cvss_score=9.8,
                is_kev=True,
            )
            info = Item(
                feed_id=feed["id"],
                item_key=f"test-info-{suffix}",
                title="Monthly newsletter",
                summary="No security content.",
                published_at=now - timedelta(days=2),
                fetched_at=now,
                severity="info",
            )
            session.add_all([critical, info])
            session.flush()
            session.add(ItemCVE(item_id=critical.id, cve_id="CVE-2025-4242"))
            return feed, critical.id

    def test_search_filter_and_pagination(self, client):
        self._seed_items(client)

        found = client.get("/api/items", params={"q": "CVE-2025-4242"}).json()
        assert found["total"] >= 1
        assert found["items"][0]["cves"] == ["CVE-2025-4242"]
        assert found["items"][0]["is_kev"] is True
        assert found["items"][0]["feed"]["name"] == "Items Feed"

        critical = client.get("/api/items", params={"severity": "critical"}).json()
        assert critical["total"] >= 1
        assert all(item["severity"] == "critical" for item in critical["items"])

        kev_only = client.get("/api/items", params={"kev": "true"}).json()
        assert kev_only["total"] >= 1

        paged = client.get(
            "/api/items", params={"sort": "severity", "per_page": 1}
        ).json()
        assert len(paged["items"]) == 1
        assert paged["has_more"] is True

    def test_item_detail_and_404(self, client):
        _, item_id = self._seed_items(client)
        detail = client.get(f"/api/items/{item_id}")
        assert detail.status_code == 200
        assert detail.json()["id"] == item_id
        assert client.get("/api/items/999999").status_code == 404

    def test_csv_export(self, client):
        self._seed_items(client)
        response = client.get("/api/export.csv", params={"q": "CVE-2025-4242"})
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/csv")
        assert "attachment; filename=" in response.headers["content-disposition"]
        body = response.content.decode("utf-8-sig")
        assert "published_at,source,category,severity,cvss,kev,cves,tags,title,link,summary" in body
        assert "CVE-2025-4242" in body


class TestKev:
    def test_catalog_filters_and_stats(self, client):
        now = utcnow()
        with session_scope() as session:
            session.add_all(
                [
                    KevEntry(
                        cve_id="CVE-2025-1111",
                        vendor="Acme",
                        product="Gateway",
                        name="Acme Gateway RCE",
                        date_added=now - timedelta(days=2),
                        known_ransomware=True,
                    ),
                    KevEntry(
                        cve_id="CVE-2020-2222",
                        vendor="OldCo",
                        product="Legacy",
                        name="Legacy flaw",
                        date_added=now - timedelta(days=900),
                    ),
                ]
            )

        recent = client.get("/api/kev", params={"recent": "true"}).json()
        assert recent["stats"]["recent_total"] >= 1
        assert all(item["cve_id"] != "CVE-2020-2222" for item in recent["items"])

        ransomware = client.get("/api/kev", params={"ransomware": "true"}).json()
        ids = {item["cve_id"] for item in ransomware["items"]}
        assert "CVE-2025-1111" in ids
        assert "CVE-2020-2222" not in ids
        assert ransomware["stats"]["ransomware_total"] >= 1

        search = client.get("/api/kev", params={"q": "gateway"}).json()
        assert search["total"] == 1
        assert search["items"][0]["cve_id"] == "CVE-2025-1111"


class TestOverview:
    def test_overview_shape(self, client):
        payload = client.get("/api/overview").json()
        for key in (
            "items_total",
            "items_24h",
            "severity_24h",
            "kev_items",
            "kev_catalog",
            "cve_mentions",
            "feeds_total",
            "worker_online",
            "server_time",
        ):
            assert key in payload
        assert set(payload["severity_24h"]) == {"critical", "high", "medium", "low", "info"}
