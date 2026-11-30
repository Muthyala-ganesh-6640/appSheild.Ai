from pathlib import Path

from app.scanners.types import CheckResult
from app.services import scan_service, verification as ver_svc
from tests.conftest import register_and_login


def _fake_scan_result_good():
    checks = [
        CheckResult("ssl", "ssl_https_available", "HTTPS Reachable", "TLS active", "info", "passed", weight=25.0),
        CheckResult("headers", "header_hsts", "Missing HSTS", "HSTS missing", "high", "failed", recommendation="Add HSTS", weight=15.0),
        CheckResult("headers", "header_csp", "CSP Configured", "CSP present", "info", "passed", weight=15.0),
        CheckResult("cookies", "cookies_none_set", "No cookies", "None set", "info", "skipped", weight=15.0, applicable=False),
        CheckResult("http_config", "http_to_https_redirect", "HTTP->HTTPS OK", "301 redirect", "info", "passed", weight=15.0),
        CheckResult("dns", "dns_resolution", "DNS OK", "A record resolved", "info", "passed", weight=15.0),
    ]
    return {
        "checks": checks,
        "security_score": 82.4,
        "score_grade": "Good",
        "coverage_percentage": 100.0,
        "category_scores": {
            "ssl": {"label": "SSL/TLS Security", "target_weight": 25, "percentage": 100.0, "passed": 1, "warning": 0, "failed": 0, "skipped": 0, "unknown": 0},
            "headers": {"label": "HTTP Security Headers", "target_weight": 30, "percentage": 50.0, "passed": 1, "warning": 0, "failed": 1, "skipped": 0, "unknown": 0},
            "cookies": {"label": "Cookie Security", "target_weight": 15, "percentage": None, "passed": 0, "warning": 0, "failed": 0, "skipped": 1, "unknown": 0},
            "http_config": {"label": "HTTPS & HTTP Configuration", "target_weight": 15, "percentage": 100.0, "passed": 1, "warning": 0, "failed": 0, "skipped": 0, "unknown": 0},
            "dns": {"label": "DNS Security Configuration", "target_weight": 15, "percentage": 100.0, "passed": 1, "warning": 0, "failed": 0, "skipped": 0, "unknown": 0},
        },
        "summary_data": {
            "domain": "report-test.example",
            "ssl": {"https_available": True, "tls_version": "TLSv1.3", "days_until_expiry": 90},
            "headers": [{"header_name": "Strict-Transport-Security", "present": False, "status": "failed", "current_value": None}],
            "cookies": [],
            "dns": {"A": ["93.184.216.34"], "DMARC": ["v=DMARC1; p=reject"]},
        },
    }


def test_scan_report_download_and_ai_fallback(client, monkeypatch):
    _, headers = register_and_login(client, "rep@example.com")
    site = client.post("/api/websites", json={"url": "report-test.example"}, headers=headers).json()

    monkeypatch.setattr(ver_svc, "_query_txt_records", lambda *a, **kw: [site["verification_token"]])
    client.post(f"/api/websites/{site['id']}/verify", json={"method": "dns_txt"}, headers=headers)

    monkeypatch.setattr(scan_service, "execute_security_scan", lambda **kw: _fake_scan_result_good())

    scan_res = client.post(f"/api/scans/{site['id']}?sync=true", headers=headers)
    assert scan_res.status_code == 202
    scan = scan_res.json()
    assert scan["status"] == "completed"
    assert scan["security_score"] == 82.4

    # AI fallback when Ollama is unreachable
    ai_res = client.post(
        "/api/ai/ask",
        json={"website_id": site["id"], "scan_id": scan["id"], "question": "Why is my score below 90?"},
        headers=headers,
    )
    assert ai_res.status_code == 200
    ai_data = ai_res.json()
    assert ai_data["provider_used"] == "evidence-fallback"
    assert "Missing HSTS" in ai_data["answer"]
    assert "penetration test" in ai_data["answer"].lower()

    # Generate AI report summary & download PDF + JSON
    gen_res = client.post("/api/ai/generate-report", json={"scan_id": scan["id"]}, headers=headers)
    assert gen_res.status_code == 200
    report_id = gen_res.json()["report_id"]

    pdf_res = client.get(f"/api/reports/{report_id}/download?format=pdf", headers=headers)
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content[:4] == b"%PDF"

    json_res = client.get(f"/api/reports/{report_id}/download?format=json", headers=headers)
    assert json_res.status_code == 200
    assert json_res.json()["website"]["domain"] == "report-test.example"
