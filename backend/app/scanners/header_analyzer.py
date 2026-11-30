from typing import Any, Dict, List, Optional

from app.scanners.types import CheckResult

HEADER_SPECS = [
    {
        "header": "strict-transport-security",
        "display": "Strict-Transport-Security",
        "check_key": "header_hsts",
        "weight": 6.0,
        "missing_severity": "high",
        "why": "Enforces HTTPS connections in browsers and helps protect against SSL-stripping and protocol downgrade attacks.",
        "fix": "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains (confirm HTTPS works everywhere before enabling preload).",
    },
    {
        "header": "content-security-policy",
        "display": "Content-Security-Policy",
        "check_key": "header_csp",
        "weight": 7.0,
        "missing_severity": "high",
        "why": "Restricts which scripts, styles, frames, and connections browsers may load, significantly reducing Cross-Site Scripting (XSS) and data injection impact.",
        "fix": "Define a strict Content-Security-Policy starting with default-src 'self'; avoid 'unsafe-inline' and 'unsafe-eval' where possible.",
    },
    {
        "header": "x-content-type-options",
        "display": "X-Content-Type-Options",
        "check_key": "header_x_content_type_options",
        "weight": 5.0,
        "missing_severity": "medium",
        "why": "Prevents browsers from MIME-sniffing responses away from the declared Content-Type, mitigating script execution in uploaded or non-HTML files.",
        "fix": "Set header: X-Content-Type-Options: nosniff",
    },
    {
        "header": "x-frame-options",
        "display": "X-Frame-Options",
        "check_key": "header_x_frame_options",
        "weight": 4.0,
        "missing_severity": "medium",
        "why": "Helps prevent clickjacking attacks by controlling whether the site may be embedded in an iframe.",
        "fix": "Set header: X-Frame-Options: DENY (or SAMEORIGIN if same-origin framing is required), and complement with CSP frame-ancestors.",
    },
    {
        "header": "referrer-policy",
        "display": "Referrer-Policy",
        "check_key": "header_referrer_policy",
        "weight": 4.0,
        "missing_severity": "low",
        "why": "Limits sensitive URL paths or query parameters from leaking to third-party origins in the Referer header.",
        "fix": "Set header: Referrer-Policy: strict-origin-when-cross-origin",
    },
    {
        "header": "permissions-policy",
        "display": "Permissions-Policy",
        "check_key": "header_permissions_policy",
        "weight": 4.0,
        "missing_severity": "low",
        "why": "Explicitly disables powerful browser APIs (camera, microphone, geolocation) that your application does not need.",
        "fix": "Set header: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    },
]


def analyze_security_headers(headers: Optional[Dict[str, str]], fetch_error: Optional[str] = None) -> Dict[str, Any]:
    """
    Analyze the 6 core HTTP security headers from an observed HTTP response.
    Returns {"checks": List[CheckResult], "header_details": List[Dict[str, Any]]}.
    """
    checks: List[CheckResult] = []
    details: List[Dict[str, Any]] = []

    if headers is None:
        for spec in HEADER_SPECS:
            details.append(
                {
                    "header_name": spec["display"],
                    "present": False,
                    "current_value": None,
                    "status": "unknown",
                    "risk_level": spec["missing_severity"],
                    "why_it_matters": spec["why"],
                    "recommended_fix": spec["fix"],
                }
            )
            checks.append(
                CheckResult(
                    category="headers",
                    check_key=spec["check_key"],
                    title=f"{spec['display']} Header Not Checked",
                    description=f"Unable to inspect {spec['display']} because no HTTP response was retrieved ({fetch_error or 'request failed'}).",
                    severity="info",
                    status="unknown",
                    evidence={"header": spec["display"], "error": fetch_error},
                    recommendation=spec["fix"],
                    weight=spec["weight"],
                )
            )
        return {"checks": checks, "header_details": details}

    normalized = {k.lower(): v for k, v in headers.items()}

    for spec in HEADER_SPECS:
        key = spec["header"]
        display = spec["display"]
        val = normalized.get(key)

        if val is None or not val.strip():
            # Special case: if X-Frame-Options is missing, check if CSP frame-ancestors covers framing
            if key == "x-frame-options" and "frame-ancestors" in (normalized.get("content-security-policy") or "").lower():
                status = "warning"
                severity = "low"
                desc = "X-Frame-Options is missing, though CSP frame-ancestors is configured. Adding X-Frame-Options provides defense-in-depth for older clients."
            else:
                status = "failed"
                severity = spec["missing_severity"]
                desc = f"{display} header is missing. {spec['why']}"

            details.append(
                {
                    "header_name": display,
                    "present": False,
                    "current_value": None,
                    "status": status,
                    "risk_level": severity,
                    "why_it_matters": spec["why"],
                    "recommended_fix": spec["fix"],
                }
            )
            checks.append(
                CheckResult(
                    category="headers",
                    check_key=spec["check_key"],
                    title=f"Missing {display} Header",
                    description=desc,
                    severity=severity,  # type: ignore[arg-type]
                    status=status,  # type: ignore[arg-type]
                    evidence={"header": display, "present": False, "value": None},
                    recommendation=spec["fix"],
                    weight=spec["weight"],
                )
            )
            continue

        # Header is present — evaluate configuration strength
        val_lower = val.lower()
        status = "passed"
        severity = "info"
        desc = f"{display} header is configured."
        rec: Optional[str] = None

        if key == "x-content-type-options" and "nosniff" not in val_lower:
            status = "warning"
            severity = "low"
            desc = f"{display} is present ('{val}'), but expected 'nosniff'."
            rec = spec["fix"]
        elif key == "strict-transport-security" and "max-age=0" in val_lower:
            status = "failed"
            severity = "high"
            desc = "Strict-Transport-Security is set with max-age=0, which disables HSTS protection."
            rec = spec["fix"]
        elif key == "content-security-policy" and ("'unsafe-inline'" in val_lower or "'unsafe-eval'" in val_lower):
            status = "warning"
            severity = "medium"
            desc = "Content-Security-Policy is present, but includes 'unsafe-inline' or 'unsafe-eval', weakening XSS protection."
            rec = "Replace 'unsafe-inline'/'unsafe-eval' with nonces or hashes where feasible."
        elif key == "x-frame-options" and not any(tok in val_lower for tok in ("deny", "sameorigin")):
            status = "warning"
            severity = "medium"
            desc = f"X-Frame-Options has an uncommon value ('{val}')."
            rec = spec["fix"]

        details.append(
            {
                "header_name": display,
                "present": True,
                "current_value": val,
                "status": status,
                "risk_level": severity if status != "passed" else "none",
                "why_it_matters": spec["why"],
                "recommended_fix": rec or "Header configured appropriately.",
            }
        )
        checks.append(
            CheckResult(
                category="headers",
                check_key=spec["check_key"],
                title=f"{display} {'Configured' if status == 'passed' else 'Needs Hardening'}",
                description=desc,
                severity=severity,  # type: ignore[arg-type]
                status=status,  # type: ignore[arg-type]
                evidence={"header": display, "present": True, "value": val},
                recommendation=rec,
                weight=spec["weight"],
            )
        )

    return {"checks": checks, "header_details": details}
