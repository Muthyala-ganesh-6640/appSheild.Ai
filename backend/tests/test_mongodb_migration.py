from pymongo.asynchronous.collection import AsyncCollection
from pymongo.errors import PyMongoError

from app.database import mongodb
from app.scanners.types import CheckResult
from app.services import scan_service, verification as ver_svc
from tests.conftest import register_and_login


def test_mongodb_connectivity_and_indexes(client, mongo_test_db):
    health = client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["database"]["engine"] == "mongodb"
    assert body["database"]["connected"] is True
    assert body["database"]["name"] == "appshield_ai_test"

    # Verify required indexes were created idempotently
    user_indexes = mongo_test_db["users"].index_information()
    assert any(idx.get("unique") and idx["key"] == [("email", 1)] for idx in user_indexes.values())
    scan_indexes = mongo_test_db["scans"].index_information()
    assert "idx_scans_website_id" in scan_indexes
    assert "idx_scans_user_id" in scan_indexes


def test_objectid_validation_returns_400(client):
    _, headers = register_and_login(client, "oid@example.com")
    assert client.get("/api/websites/not-a-valid-objectid", headers=headers).status_code == 400
    assert client.delete("/api/websites/12345", headers=headers).status_code == 400
    assert client.post("/api/scans/bad-id", headers=headers).status_code == 400
    assert client.get("/api/scans/bad-id", headers=headers).status_code == 400
    assert client.get("/api/reports/bad-id", headers=headers).status_code == 400
    assert client.patch("/api/alerts/bad-id/read", headers=headers).status_code == 400
    assert client.delete("/api/schedules/bad-id", headers=headers).status_code == 400


def test_pagination_and_dashboard_aggregation(client, monkeypatch):
    _, headers = register_and_login(client, "agg@example.com")
    site = client.post("/api/websites", json={"url": "agg-site.example"}, headers=headers).json()
    monkeypatch.setattr(ver_svc, "_query_txt_records", lambda *a, **kw: [site["verification_token"]])
    client.post(f"/api/websites/{site['id']}/verify", json={"method": "dns_txt"}, headers=headers)

    scores = [80.0, 90.0, 70.0]
    for idx, sc in enumerate(scores):
        monkeypatch.setattr(
            scan_service,
            "execute_security_scan",
            lambda sc=sc, **kw: {
                "checks": [
                    CheckResult("ssl", "ssl_https_available", "HTTPS", "OK", "info", "passed", weight=25.0),
                    CheckResult("headers", "header_csp", "Missing CSP", "Missing", "critical", "failed", recommendation="Add CSP", weight=30.0),
                ],
                "security_score": sc,
                "score_grade": "Good",
                "coverage_percentage": 100.0,
                "category_scores": {},
                "summary_data": {"domain": "agg-site.example", "ssl": {"https_available": True}, "headers": [], "cookies": [], "dns": {}},
            },
        )
        res = client.post(f"/api/scans/{site['id']}?sync=true", headers=headers)
        assert res.status_code == 202

    # Pagination
    p1 = client.get("/api/scans?page=1&page_size=2", headers=headers).json()
    assert p1["total"] == 3
    assert len(p1["items"]) == 2
    p2 = client.get("/api/scans?page=2&page_size=2", headers=headers).json()
    assert len(p2["items"]) == 1

    # Dashboard aggregation uses latest completed scan (70.0) & counts critical findings
    summary = client.get("/api/dashboard/summary", headers=headers).json()
    assert summary["total_websites"] == 1
    assert summary["verified_websites"] == 1
    assert summary["total_scans"] == 3
    assert summary["average_security_score"] == 70.0
    assert summary["critical_issues"] == 1

    trends = client.get("/api/dashboard/trends", headers=headers).json()
    assert len(trends["score_trend"]) >= 1
    assert any(s["severity"] == "critical" and s["count"] == 1 for s in trends["vulnerabilities_by_severity"])


def test_database_disconnection_handling(client, monkeypatch):
    async def broken_ping():
        return False

    monkeypatch.setattr("app.main.ping_mongo", broken_ping)
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "degraded"
    assert health.json()["database"]["connected"] is False

    # Simulate PyMongoError during endpoint DB lookup -> graceful 503
    _, headers = register_and_login(client, "disc@example.com")

    async def raise_on_find(*a, **kw):
        raise PyMongoError("Simulated MongoDB timeout")

    monkeypatch.setattr(AsyncCollection, "find_one", raise_on_find)
    res = client.get("/api/auth/me", headers=headers)
    assert res.status_code == 503
    assert "unavailable" in res.json()["detail"].lower()

    # Also simulate uninitialized db handle -> graceful 503
    monkeypatch.setattr(mongodb.mongo_manager, "db", None)
    res_uninit = client.get("/api/auth/me", headers=headers)
    assert res_uninit.status_code == 503
