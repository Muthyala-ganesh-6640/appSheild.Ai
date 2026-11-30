from http.cookies import SimpleCookie
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.core.ssrf import SSRFValidationError
from app.scanners.ssrf_client import fetch_url_safely
from app.scanners.types import CheckResult, HttpFetchResult


def _parse_set_cookies(set_cookie_headers: List[str]) -> List[Dict[str, Any]]:
    parsed_list: List[Dict[str, Any]] = []
    for raw in set_cookie_headers:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts:
            continue
        name_val = parts[0]
        cookie_name = name_val.split("=", 1)[0].strip()
        attrs_lower = [p.lower() for p in parts[1:]]
        samesite_val = None
        for attr in parts[1:]:
            if attr.lower().startswith("samesite="):
                samesite_val = attr.split("=", 1)[1].strip()
        parsed_list.append(
            {
                "name": cookie_name,
                "secure": "secure" in attrs_lower,
                "httponly": "httponly" in attrs_lower,
                "samesite": samesite_val,
                "raw_redacted": f"{cookie_name}=<redacted>; {'; '.join(parts[1:])}",
            }
        )
    return parsed_list


def analyze_cookies(set_cookie_headers: Optional[List[str]], fetch_succeeded: bool) -> Dict[str, Any]:
    """
    Analyze cookie attributes (Secure, HttpOnly, SameSite).
    IMPORTANT: Never report missing cookies as vulnerabilities when the website sets no cookies.
    """
    checks: List[CheckResult] = []
    cookie_details: List[Dict[str, Any]] = []

    if not fetch_succeeded or set_cookie_headers is None:
        checks.append(
            CheckResult(
                category="cookies",
                check_key="cookies_inspection",
                title="Cookie Security Not Assessed",
                description="HTTP response was unavailable; cookie attributes could not be inspected.",
                severity="info",
                status="unknown",
                evidence={},
                recommendation="Ensure the website is reachable over HTTP(S) to inspect Set-Cookie attributes.",
                weight=15.0,
            )
        )
        return {"checks": checks, "cookies": cookie_details}

    if len(set_cookie_headers) == 0:
        checks.append(
            CheckResult(
                category="cookies",
                check_key="cookies_none_set",
                title="No Cookies Set by Website",
                description="The inspected HTTP response did not issue any Set-Cookie headers. Cookie attribute checks are not applicable and no cookie vulnerabilities are reported.",
                severity="info",
                status="skipped",
                evidence={"cookies_observed": 0},
                recommendation=None,
                weight=15.0,
                applicable=False,
            )
        )
        return {"checks": checks, "cookies": cookie_details}

    cookie_details = _parse_set_cookies(set_cookie_headers)
    missing_secure = [c["name"] for c in cookie_details if not c["secure"]]
    missing_httponly = [c["name"] for c in cookie_details if not c["httponly"]]
    missing_samesite = [c["name"] for c in cookie_details if not c["samesite"]]
    weak_samesite_none = [
        c["name"] for c in cookie_details if (c["samesite"] or "").lower() == "none" and not c["secure"]
    ]

    # 1. Secure attribute (5 pts)
    if missing_secure:
        checks.append(
            CheckResult(
                category="cookies",
                check_key="cookie_secure_flag",
                title="Cookies Missing Secure Attribute",
                description=f"{len(missing_secure)} cookie(s) lack the Secure flag and could be transmitted over unencrypted HTTP.",
                severity="high",
                status="failed",
                evidence={"cookies_missing_secure": missing_secure, "total_cookies": len(cookie_details)},
                recommendation="Add the Secure attribute to all cookies so browsers only transmit them over HTTPS.",
                weight=5.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="cookies",
                check_key="cookie_secure_flag",
                title="All Observed Cookies Have Secure Attribute",
                description="Every observed Set-Cookie header includes the Secure attribute.",
                severity="info",
                status="passed",
                evidence={"total_cookies": len(cookie_details)},
                recommendation=None,
                weight=5.0,
            )
        )

    # 2. HttpOnly attribute (5 pts)
    if missing_httponly:
        checks.append(
            CheckResult(
                category="cookies",
                check_key="cookie_httponly_flag",
                title="Cookies Missing HttpOnly Attribute",
                description=f"{len(missing_httponly)} cookie(s) lack the HttpOnly flag, allowing client-side JavaScript to read them (relevant for session/auth cookies).",
                severity="medium",
                status="warning",
                evidence={"cookies_missing_httponly": missing_httponly, "total_cookies": len(cookie_details)},
                recommendation="Add HttpOnly to all session and authentication cookies to mitigate XSS token theft.",
                weight=5.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="cookies",
                check_key="cookie_httponly_flag",
                title="All Observed Cookies Have HttpOnly Attribute",
                description="Every observed Set-Cookie header includes the HttpOnly attribute.",
                severity="info",
                status="passed",
                evidence={"total_cookies": len(cookie_details)},
                recommendation=None,
                weight=5.0,
            )
        )

    # 3. SameSite attribute (5 pts)
    if weak_samesite_none:
        checks.append(
            CheckResult(
                category="cookies",
                check_key="cookie_samesite_flag",
                title="SameSite=None Cookie Without Secure Flag",
                description="Cookies configured with SameSite=None must also set the Secure attribute.",
                severity="high",
                status="failed",
                evidence={"invalid_samesite_cookies": weak_samesite_none},
                recommendation="Set SameSite=Lax or SameSite=Strict, or pair SameSite=None with Secure.",
                weight=5.0,
            )
        )
    elif missing_samesite:
        checks.append(
            CheckResult(
                category="cookies",
                check_key="cookie_samesite_flag",
                title="Cookies Missing SameSite Attribute",
                description=f"{len(missing_samesite)} cookie(s) do not explicitly set SameSite (Lax/Strict/None).",
                severity="low",
                status="warning",
                evidence={"cookies_missing_samesite": missing_samesite},
                recommendation="Explicitly set SameSite=Lax or SameSite=Strict to protect against Cross-Site Request Forgery (CSRF).",
                weight=5.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="cookies",
                check_key="cookie_samesite_flag",
                title="All Observed Cookies Configure SameSite",
                description="Every observed cookie includes an explicit SameSite attribute.",
                severity="info",
                status="passed",
                evidence={"total_cookies": len(cookie_details)},
                recommendation=None,
                weight=5.0,
            )
        )

    return {"checks": checks, "cookies": cookie_details}


def analyze_http_configuration(
    domain: str,
    https_result: Optional[HttpFetchResult],
    http_port: int = 80,
    allow_private: Optional[bool] = None,
    allowed_ports_override: Optional[Set[int]] = None,
    client_override=None,
) -> Dict[str, Any]:
    """
    Analyze:
    - HTTP-to-HTTPS redirect behavior (6 pts)
    - Server/technology version disclosure (4 pts)
    - Insecure HTTP resource references / mixed content (5 pts)
    """
    checks: List[CheckResult] = []
    http_redirect_info: Dict[str, Any] = {"checked": False}

    # 1. Check HTTP -> HTTPS redirect behavior
    http_url = f"http://{domain}:{http_port}/" if http_port != 80 else f"http://{domain}/"
    try:
        http_resp = fetch_url_safely(
            http_url,
            follow_redirects=False,
            allow_private=allow_private,
            allowed_ports_override=allowed_ports_override,
            client_override=client_override,
        )
        location = http_resp.headers.get("location", "")
        http_redirect_info = {
            "checked": True,
            "http_status": http_resp.status_code,
            "location": location,
        }
        if http_resp.status_code in {301, 302, 307, 308} and location.lower().startswith("https://"):
            loc_host = (urlparse(location).hostname or "").lower()
            if loc_host == domain or loc_host.endswith(f".{domain}") or domain.endswith(f".{loc_host}"):
                checks.append(
                    CheckResult(
                        category="http_config",
                        check_key="http_to_https_redirect",
                        title="HTTP Redirects Cleanly to HTTPS",
                        description=f"Plain HTTP requests return {http_resp.status_code} redirecting to {location}.",
                        severity="info",
                        status="passed",
                        evidence=http_redirect_info,
                        recommendation=None,
                        weight=6.0,
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        category="http_config",
                        check_key="http_to_https_redirect",
                        title="HTTP Redirects to Different Hostname",
                        description=f"HTTP redirected to a different domain ({location}). Verify this redirect target is intentional.",
                        severity="medium",
                        status="warning",
                        evidence=http_redirect_info,
                        recommendation=f"Ensure http://{domain}/ redirects directly to https://{domain}/.",
                        weight=6.0,
                    )
                )
        elif http_resp.status_code < 400:
            checks.append(
                CheckResult(
                    category="http_config",
                    check_key="http_to_https_redirect",
                    title="HTTP Does Not Redirect to HTTPS",
                    description=f"Plain HTTP returned status {http_resp.status_code} without redirecting to HTTPS.",
                    severity="high",
                    status="failed",
                    evidence=http_redirect_info,
                    recommendation="Configure your web server or CDN to issue a 301 permanent redirect from HTTP (port 80) to HTTPS (port 443).",
                    weight=6.0,
                )
            )
        else:
            checks.append(
                CheckResult(
                    category="http_config",
                    check_key="http_to_https_redirect",
                    title="HTTP Port Returned Non-Redirect Status",
                    description=f"Plain HTTP returned status {http_resp.status_code}.",
                    severity="low",
                    status="warning",
                    evidence=http_redirect_info,
                    recommendation="Redirect HTTP traffic to HTTPS with a 301 status code.",
                    weight=6.0,
                )
            )
    except (SSRFValidationError, Exception) as exc:
        http_redirect_info = {"checked": False, "error": str(exc)}
        checks.append(
            CheckResult(
                category="http_config",
                check_key="http_to_https_redirect",
                title="HTTP-to-HTTPS Redirect Check Unavailable",
                description=f"Could not connect to plain HTTP port ({exc}). If port 80 is intentionally closed, ensure HSTS is enabled.",
                severity="info",
                status="unknown",
                evidence=http_redirect_info,
                recommendation="If HTTP port 80 is open, configure a 301 redirect to HTTPS.",
                weight=6.0,
            )
        )

    # 2. Server version disclosure & risky redirects on HTTPS response
    if https_result is None:
        checks.append(
            CheckResult(
                category="http_config",
                check_key="http_server_disclosure",
                title="Server Information Disclosure Not Checked",
                description="Primary HTTP(S) response was unavailable.",
                severity="info",
                status="unknown",
                evidence={},
                recommendation="Verify server headers once endpoint is reachable.",
                weight=4.0,
            )
        )
        checks.append(
            CheckResult(
                category="http_config",
                check_key="http_insecure_resources",
                title="Mixed Content / Insecure HTTP References Not Checked",
                description="HTML body was unavailable for passive inspection.",
                severity="info",
                status="unknown",
                evidence={},
                recommendation="Verify page resources use HTTPS once endpoint is reachable.",
                weight=5.0,
            )
        )
        return {"checks": checks, "http_redirect": http_redirect_info, "disclosed_headers": {}, "insecure_refs": []}

    disclosed: Dict[str, str] = {}
    for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if hdr in https_result.headers and https_result.headers[hdr].strip():
            disclosed[hdr] = https_result.headers[hdr].strip()

    # Flag only when version numbers or detailed technology headers like X-Powered-By are exposed
    versioned_disclosure = {
        k: v
        for k, v in disclosed.items()
        if k != "server" or any(ch.isdigit() for ch in v)
    }

    if versioned_disclosure:
        checks.append(
            CheckResult(
                category="http_config",
                check_key="http_server_disclosure",
                title="Server / Technology Version Information Disclosed",
                description="HTTP response headers expose software or version details that can aid attacker reconnaissance.",
                severity="low",
                status="warning",
                evidence={"disclosed_headers": versioned_disclosure},
                recommendation="Suppress X-Powered-By and strip version numbers from the Server header (e.g., server_tokens off in Nginx).",
                weight=4.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="http_config",
                check_key="http_server_disclosure",
                title="No Sensitive Server Version Disclosure Detected",
                description="Response headers do not expose detailed software versions or X-Powered-By stacks.",
                severity="info",
                status="passed",
                evidence={"observed_server_header": disclosed.get("server")},
                recommendation=None,
                weight=4.0,
            )
        )

    # Also check risky redirect chain if redirects occurred
    if https_result.redirect_chain:
        downgrade_hops = [
            hop for hop in https_result.redirect_chain
            if hop["from_url"].startswith("https://") and hop["to_url"].startswith("http://")
        ]
        if downgrade_hops:
            checks.append(
                CheckResult(
                    category="http_config",
                    check_key="http_redirect_downgrade",
                    title="HTTPS-to-HTTP Redirect Downgrade Detected",
                    description="An HTTPS request redirected back to an unencrypted HTTP URL.",
                    severity="high",
                    status="failed",
                    evidence={"downgrade_hops": downgrade_hops},
                    recommendation="Ensure all redirect targets use HTTPS.",
                    weight=0.0,
                )
            )

    # 3. Passive HTML inspection for insecure http:// resource references
    insecure_refs: List[Dict[str, str]] = []
    content_type = https_result.headers.get("content-type", "").lower()
    if "html" in content_type or "<html" in https_result.body_text[:500].lower():
        soup = BeautifulSoup(https_result.body_text, "html.parser")
        tag_attrs = [
            ("script", "src"),
            ("img", "src"),
            ("link", "href"),
            ("iframe", "src"),
            ("form", "action"),
        ]
        for tag_name, attr in tag_attrs:
            for el in soup.find_all(tag_name):
                val = el.get(attr)
                if isinstance(val, str) and val.strip().lower().startswith("http://"):
                    insecure_refs.append({"tag": tag_name, "attr": attr, "url": val.strip()[:200]})
                    if len(insecure_refs) >= 20:
                        break
            if len(insecure_refs) >= 20:
                break

    if insecure_refs:
        checks.append(
            CheckResult(
                category="http_config",
                check_key="http_insecure_resources",
                title="Insecure HTTP Resource References Detected (Mixed Content)",
                description=f"Found {len(insecure_refs)} reference(s) to plain http:// URLs in the HTML document.",
                severity="medium",
                status="failed",
                evidence={"insecure_references": insecure_refs[:10], "count": len(insecure_refs)},
                recommendation="Update all script, stylesheet, image, iframe, and form references to use HTTPS URLs.",
                weight=5.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="http_config",
                check_key="http_insecure_resources",
                title="No Insecure HTTP Resource References Detected",
                description="Passive inspection of the HTML response found no plain http:// scripts, stylesheets, images, or form actions.",
                severity="info",
                status="passed",
                evidence={"checked_content_type": content_type or "unknown"},
                recommendation=None,
                weight=5.0,
            )
        )

    return {
        "checks": checks,
        "http_redirect": http_redirect_info,
        "disclosed_headers": disclosed,
        "insecure_refs": insecure_refs,
    }
