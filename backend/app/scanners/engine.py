from typing import Any, Dict, List, Optional, Set

from app.core.ssrf import SSRFValidationError
from app.scanners.dns_checker import run_dns_checks
from app.scanners.header_analyzer import analyze_security_headers
from app.scanners.http_config import analyze_cookies, analyze_http_configuration
from app.scanners.scoring import calculate_security_score
from app.scanners.ssl_checker import run_ssl_checks
from app.scanners.ssrf_client import fetch_url_safely
from app.scanners.types import CheckResult, HttpFetchResult


def execute_security_scan(
    domain: str,
    https_port: int = 443,
    http_port: int = 80,
    allow_private: Optional[bool] = None,
    allowed_ports_override: Optional[Set[int]] = None,
    dkim_selector: Optional[str] = None,
    client_override=None,
    skip_ssl: bool = False,
    skip_dns: bool = False,
) -> Dict[str, Any]:
    """
    Execute the complete, passive, non-invasive security assessment pipeline for a verified domain.
    """
    all_checks: List[CheckResult] = []

    # A. SSL Certificate Checker
    if skip_ssl:
        ssl_result = {"checks": [], "metadata": {"https_available": None, "skipped": True}}
    else:
        ssl_result = run_ssl_checks(domain=domain, port=https_port, allow_private=allow_private)
        all_checks.extend(ssl_result["checks"])

    # Fetch HTTPS (or HTTP fallback if HTTPS failed) safely for header/cookie/content inspection
    https_url = f"https://{domain}:{https_port}/" if https_port != 443 else f"https://{domain}/"
    http_fallback_url = f"http://{domain}:{http_port}/" if http_port != 80 else f"http://{domain}/"

    primary_fetch: Optional[HttpFetchResult] = None
    fetch_error: Optional[str] = None

    try:
        primary_fetch = fetch_url_safely(
            https_url,
            follow_redirects=True,
            allow_private=allow_private,
            allowed_ports_override=allowed_ports_override,
            client_override=client_override,
        )
    except SSRFValidationError as exc:
        fetch_error = str(exc)
    except Exception as exc:
        fetch_error = str(exc)
        # Try HTTP fallback only for passive inspection if HTTPS failed
        try:
            primary_fetch = fetch_url_safely(
                http_fallback_url,
                follow_redirects=True,
                allow_private=allow_private,
                allowed_ports_override=allowed_ports_override,
                client_override=client_override,
            )
        except Exception as fallback_exc:
            fetch_error = f"HTTPS error: {exc}; HTTP fallback error: {fallback_exc}"

    # B. HTTP Security Header Analyzer
    header_result = analyze_security_headers(
        headers=primary_fetch.headers if primary_fetch else None,
        fetch_error=fetch_error,
    )
    all_checks.extend(header_result["checks"])

    # C. HTTP Configuration & Cookie Analyzer
    cookie_result = analyze_cookies(
        set_cookie_headers=primary_fetch.set_cookie_headers if primary_fetch else None,
        fetch_succeeded=primary_fetch is not None,
    )
    all_checks.extend(cookie_result["checks"])

    http_config_result = analyze_http_configuration(
        domain=domain,
        https_result=primary_fetch,
        http_port=http_port,
        allow_private=allow_private,
        allowed_ports_override=allowed_ports_override,
        client_override=client_override,
    )
    all_checks.extend(http_config_result["checks"])

    # D. DNS Security Checker
    if skip_dns:
        dns_result = {"checks": [], "records": {}}
    else:
        dns_result = run_dns_checks(domain=domain, dkim_selector=dkim_selector)
        all_checks.extend(dns_result["checks"])

    # E. Transparent Security Scoring
    score_bundle = calculate_security_score(all_checks)

    summary_data = {
        "domain": domain,
        "ssl": ssl_result["metadata"],
        "headers": header_result["header_details"],
        "cookies": cookie_result["cookies"],
        "http_config": {
            "http_redirect": http_config_result["http_redirect"],
            "disclosed_headers": http_config_result["disclosed_headers"],
            "insecure_refs_count": len(http_config_result["insecure_refs"]),
            "insecure_refs": http_config_result["insecure_refs"],
            "final_url": primary_fetch.final_url if primary_fetch else None,
            "http_status": primary_fetch.status_code if primary_fetch else None,
            "fetch_error": fetch_error,
        },
        "dns": dns_result["records"],
        "scoring_rules": score_bundle["scoring_rules"],
        "status_counts": score_bundle["status_counts"],
        "incomplete_assessment": score_bundle["incomplete_assessment"],
    }

    return {
        "checks": all_checks,
        "security_score": score_bundle["security_score"],
        "score_grade": score_bundle["score_grade"],
        "coverage_percentage": score_bundle["coverage_percentage"],
        "category_scores": score_bundle["category_scores"],
        "summary_data": summary_data,
    }
