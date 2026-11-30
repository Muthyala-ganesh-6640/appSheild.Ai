from app.scanners.scoring import calculate_security_score, grade_from_score
from app.scanners.types import CheckResult


def test_scoring_weights_and_coverage():
    checks = [
        CheckResult("ssl", "ssl_https_available", "HTTPS", "", "info", "passed", weight=25.0),
        CheckResult("headers", "h1", "H1", "", "info", "passed", weight=15.0),
        CheckResult("headers", "h2", "H2", "", "high", "failed", weight=15.0),
        CheckResult("cookies", "c_none", "No cookies", "", "info", "skipped", weight=15.0, applicable=False),
        CheckResult("http_config", "hc", "HC", "", "info", "passed", weight=15.0),
        CheckResult("dns", "dns_res", "DNS", "", "info", "unknown", weight=15.0),
    ]
    res = calculate_security_score(checks)
    # Applicable total = 25 + 15 + 15 + 15 + 15 = 85
    # Earned = 25 + 15 + 0 + 15 + 0 = 55 -> 55/85 = 64.7%
    assert res["security_score"] == 64.7
    assert res["score_grade"] == "Needs Improvement"
    # Applicable checks = 5 (cookies skipped excluded), performed = 4 -> 80% coverage
    assert res["coverage_percentage"] == 80.0
    assert res["incomplete_assessment"] is True
    assert res["category_scores"]["cookies"]["percentage"] is None


def test_grade_boundaries():
    assert grade_from_score(95) == "Excellent"
    assert grade_from_score(80) == "Good"
    assert grade_from_score(60) == "Needs Improvement"
    assert grade_from_score(30) == "Poor"
    assert grade_from_score(10) == "Critical"
