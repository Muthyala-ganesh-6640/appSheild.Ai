from datetime import datetime, timedelta, timezone

from bson import ObjectId

from app.database.mongodb import COLLECTION_SCAN_SCHEDULES, mongo_manager
from app.scanners.types import CheckResult
from app.services import scan_service, scheduler_service, verification as ver_svc
from tests.conftest import register_and_login


def test_user_data_isolation_across_endpoints(client, monkeypatch):
    _, headers_a = register_and_login(client, "usera@example.com", "User A")
    _, headers_b = register_and_login(client, "userb@example.com", "User B")

    site_a = client.post("/api/websites", json={"url": "private-a.example"}, headers=headers_a).json()
    monkeypatch.setattr(ver_svc, "_query_txt_records", lambda *a, **kw: [site_a["verification_token"]])
    client.post(f"/api/websites/{site_a['id']}/verify", json={"method": "dns_txt"}, headers=headers_a)

    monkeypatch.setattr(
        scan_service,
        "execute_security_scan",
        lambda **kw: {
            "checks": [CheckResult("ssl", "ssl_https_available", "No HTTPS", "Failed", "critical", "failed", weight=25.0)],
            "security_score": 0.0,
            "score_grade": "Critical",
            "coverage_percentage": 100.0,
            "category_scores": {},
            "summary_data": {"domain": "private-a.example", "ssl": {"days_until_expiry": 5}, "headers": [], "cookies": [], "dns": {}},
        },
    )
    scan_a = client.post(f"/api/scans/{site_a['id']}?sync=true", headers=headers_a).json()

    # User B cannot view, verify, delete, or scan User A's resources
    assert client.get(f"/api/websites/{site_a['id']}", headers=headers_b).status_code == 404
    assert client.delete(f"/api/websites/{site_a['id']}", headers=headers_b).status_code == 404
    assert client.post(f"/api/websites/{site_a['id']}/verify", headers=headers_b).status_code == 404
    assert client.post(f"/api/scans/{site_a['id']}", headers=headers_b).status_code == 404
    assert client.get(f"/api/scans/{scan_a['id']}", headers=headers_b).status_code == 404
    assert client.get(f"/api/scans/{scan_a['id']}/findings", headers=headers_b).status_code == 404
    assert client.post("/api/ai/ask", json={"website_id": site_a["id"], "question": "Explain"}, headers=headers_b).status_code == 404
    assert client.get("/api/websites", headers=headers_b).json() == []
    assert client.get("/api/alerts", headers=headers_b).json() == []


def test_alerts_comparison_and_scheduler(client, mongo_test_db, monkeypatch):
    _, headers = register_and_login(client, "monitor@example.com")
    site = client.post("/api/websites", json={"url": "monitored.example"}, headers=headers).json()
    monkeypatch.setattr(ver_svc, "_query_txt_records", lambda *a, **kw: [site["verification_token"]])
    client.post(f"/api/websites/{site['id']}/verify", json={"method": "dns_txt"}, headers=headers)

    # First scan: score 90
    monkeypatch.setattr(
        scan_service,
        "execute_security_scan",
        lambda **kw: {
            "checks": [CheckResult("ssl", "ssl_https_available", "HTTPS OK", "OK", "info", "passed", weight=25.0)],
            "security_score": 90.0,
            "score_grade": "Excellent",
            "coverage_percentage": 100.0,
            "category_scores": {},
            "summary_data": {
                "domain": "monitored.example",
                "ssl": {"days_until_expiry": 10, "not_after": "2026-12-09"},
                "headers": [{"header_name": "Content-Security-Policy", "present": True, "current_value": "default-src 'self'"}],
                "cookies": [],
                "dns": {},
            },
        },
    )
    client.post(f"/api/scans/{site['id']}?sync=true", headers=headers)

    # Create schedule
    sched_res = client.post("/api/schedules", json={"website_id": site["id"], "frequency": "daily", "enabled": True}, headers=headers)
    assert sched_res.status_code == 201
    sched_id = sched_res.json()["id"]

    # Force schedule due in MongoDB
    mongo_test_db[COLLECTION_SCAN_SCHEDULES].update_one(
        {"_id": ObjectId(sched_id)},
        {"$set": {"next_scan_at": datetime.now(timezone.utc) - timedelta(minutes=1)}},
    )

    # Degrade scan score to 40 -> triggers score_drop, critical_finding, ssl_expiring & config_change alerts
    monkeypatch.setattr(
        scan_service,
        "execute_security_scan",
        lambda **kw: {
            "checks": [CheckResult("headers", "header_csp", "Missing CSP", "Removed", "critical", "failed", weight=30.0)],
            "security_score": 40.0,
            "score_grade": "Poor",
            "coverage_percentage": 100.0,
            "category_scores": {},
            "summary_data": {
                "domain": "monitored.example",
                "ssl": {"days_until_expiry": 10, "not_after": "2026-12-09"},
                "headers": [{"header_name": "Content-Security-Policy", "present": False, "current_value": None}],
                "cookies": [],
                "dns": {},
            },
        },
    )
    executed = client.portal.call(scheduler_service.process_due_schedules, mongo_manager.db)
    assert executed == 1

    alerts = client.get("/api/alerts", headers=headers).json()
    alert_types = {a["type"] for a in alerts}
    assert "ssl_expiring" in alert_types
    assert "score_drop" in alert_types
    assert "critical_finding" in alert_types
    assert "config_change" in alert_types

    # Mark one alert read
    mark_res = client.patch(f"/api/alerts/{alerts[0]['id']}/read", headers=headers)
    assert mark_res.status_code == 200
    assert mark_res.json()["is_read"] is True
