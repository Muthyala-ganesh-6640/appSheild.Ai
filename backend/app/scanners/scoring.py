from typing import Any, Dict, List

from app.scanners.types import CheckResult

CATEGORY_TARGET_WEIGHTS = {
    "ssl": 25.0,
    "headers": 30.0,
    "cookies": 15.0,
    "http_config": 15.0,
    "dns": 15.0,
}

CATEGORY_LABELS = {
    "ssl": "SSL/TLS Security",
    "headers": "HTTP Security Headers",
    "cookies": "Cookie Security",
    "http_config": "HTTPS & HTTP Configuration",
    "dns": "DNS Security Configuration",
}

SCORING_RULES_DOC = {
    "scale": "0-100",
    "weights": CATEGORY_TARGET_WEIGHTS,
    "grades": [
        {"min": 90, "max": 100, "label": "Excellent"},
        {"min": 75, "max": 89.99, "label": "Good"},
        {"min": 50, "max": 74.99, "label": "Needs Improvement"},
        {"min": 25, "max": 49.99, "label": "Poor"},
        {"min": 0, "max": 24.99, "label": "Critical"},
    ],
    "rules": [
        "Passed checks earn 100% of their check weight.",
        "Warning checks earn 50% of their check weight.",
        "Failed checks earn 0% of their check weight.",
        "Unknown checks (network/timeout/unverified) earn 0 points and reduce assessment coverage.",
        "Skipped inapplicable checks (e.g. cookie flags when no cookies are set, or unknown DKIM selector) are not penalized and excluded from the applicable denominator.",
    ],
}


def grade_from_score(score: float) -> str:
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 50:
        return "Needs Improvement"
    if score >= 25:
        return "Poor"
    return "Critical"


def calculate_security_score(checks: List[CheckResult]) -> Dict[str, Any]:
    """
    Transparently calculate 0-100 security score and assessment coverage
    strictly from actual check results. Never awards points for unperformed checks.
    """
    cat_stats: Dict[str, Dict[str, Any]] = {
        cat: {
            "label": CATEGORY_LABELS[cat],
            "target_weight": weight,
            "applicable_weight": 0.0,
            "earned_points": 0.0,
            "checks_total": 0,
            "checks_performed": 0,
            "passed": 0,
            "warning": 0,
            "failed": 0,
            "skipped": 0,
            "unknown": 0,
        }
        for cat, weight in CATEGORY_TARGET_WEIGHTS.items()
    }

    total_checks = 0
    performed_checks = 0
    status_counts = {"passed": 0, "warning": 0, "failed": 0, "skipped": 0, "unknown": 0}

    for chk in checks:
        cat = chk.category
        if cat not in cat_stats:
            continue
        st = chk.status
        status_counts[st] = status_counts.get(st, 0) + 1
        cat_stats[cat]["checks_total"] += 1
        cat_stats[cat][st] += 1
        total_checks += 1

        if st in {"passed", "warning", "failed"}:
            performed_checks += 1
            cat_stats[cat]["checks_performed"] += 1

        # Skipped N/A checks (applicable=False) do not count toward applicable denominator
        if not chk.applicable or st == "skipped":
            continue

        cat_stats[cat]["applicable_weight"] += chk.weight
        if st == "passed":
            cat_stats[cat]["earned_points"] += chk.weight
        elif st == "warning":
            cat_stats[cat]["earned_points"] += chk.weight * 0.5
        # failed and unknown earn 0.0 points

    total_applicable_weight = 0.0
    total_earned_points = 0.0

    for cat, stats in cat_stats.items():
        app_w = stats["applicable_weight"]
        earned = stats["earned_points"]
        total_applicable_weight += app_w
        total_earned_points += earned
        if app_w > 0:
            stats["percentage"] = round((earned / app_w) * 100.0, 1)
            stats["normalized_points"] = round((earned / app_w) * stats["target_weight"], 2)
        else:
            stats["percentage"] = None
            stats["normalized_points"] = None

    overall_score = round((total_earned_points / total_applicable_weight) * 100.0, 1) if total_applicable_weight > 0 else 0.0
    # Coverage reflects performed checks out of all applicable checks (and also notes skipped N/A checks)
    applicable_check_count = sum(1 for c in checks if c.applicable and c.status != "skipped")
    coverage_percentage = round((performed_checks / applicable_check_count) * 100.0, 1) if applicable_check_count > 0 else 0.0

    return {
        "security_score": overall_score,
        "score_grade": grade_from_score(overall_score),
        "coverage_percentage": coverage_percentage,
        "incomplete_assessment": coverage_percentage < 100.0,
        "status_counts": status_counts,
        "total_checks": total_checks,
        "performed_checks": performed_checks,
        "applicable_check_count": applicable_check_count,
        "category_scores": cat_stats,
        "scoring_rules": SCORING_RULES_DOC,
    }
