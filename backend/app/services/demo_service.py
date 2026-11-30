from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from bson import ObjectId
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import get_settings
from app.core.security import hash_password
from app.database.mongodb import (
    COLLECTION_AI_CONVERSATIONS,
    COLLECTION_ALERTS,
    COLLECTION_FINDINGS,
    COLLECTION_REPORTS,
    COLLECTION_SCANS,
    COLLECTION_SCAN_SCHEDULES,
    COLLECTION_USERS,
    COLLECTION_WEBSITES,
    get_col,
)
from app.models.documents import (
    AIConversationDocument,
    AlertDocument,
    FindingDocument,
    ReportDocument,
    ScanDocument,
    ScanScheduleDocument,
    UserDocument,
    WebsiteDocument,
    default_notification_prefs,
)
from app.reports.generator import write_report_files
from app.scanners.header_analyzer import HEADER_SPECS
from app.scanners.scoring import SCORING_RULES_DOC


def _cat_scores(ssl_pct: float, hdr_pct: float, cookie_pct: float | None, http_pct: float, dns_pct: float, counts: dict) -> Dict[str, Any]:
    return {
        "ssl": {"label": "SSL/TLS Security", "target_weight": 25.0, "percentage": ssl_pct, **counts["ssl"]},
        "headers": {"label": "HTTP Security Headers", "target_weight": 30.0, "percentage": hdr_pct, **counts["headers"]},
        "cookies": {"label": "Cookie Security", "target_weight": 15.0, "percentage": cookie_pct, **counts["cookies"]},
        "http_config": {"label": "HTTPS & HTTP Configuration", "target_weight": 15.0, "percentage": http_pct, **counts["http_config"]},
        "dns": {"label": "DNS Security Configuration", "target_weight": 15.0, "percentage": dns_pct, **counts["dns"]},
    }


def _header_row(spec: dict, present: bool, val: str | None, status: str) -> Dict[str, Any]:
    return {
        "header_name": spec["display"],
        "present": present,
        "current_value": val,
        "status": status,
        "risk_level": "none" if status == "passed" else spec["missing_severity"],
        "why_it_matters": spec["why"],
        "recommended_fix": "Header configured appropriately." if status == "passed" else spec["fix"],
    }


async def seed_demo_environment(db: AsyncDatabase, reset: bool = False) -> Dict[str, Any]:
    """
    Seed or reset the isolated `demo_*` MongoDB collections with canonical sample data.
    Never accesses or modifies production collections.
    """
    settings = get_settings()
    demo_email = settings.DEMO_USER_EMAIL.strip().lower()

    if reset:
        for base in [
            COLLECTION_AI_CONVERSATIONS,
            COLLECTION_SCAN_SCHEDULES,
            COLLECTION_ALERTS,
            COLLECTION_REPORTS,
            COLLECTION_FINDINGS,
            COLLECTION_SCANS,
            COLLECTION_WEBSITES,
        ]:
            await get_col(db, base, is_demo=True).delete_many({})
    else:
        existing_user = await get_col(db, COLLECTION_USERS, is_demo=True).find_one({"email": demo_email})
        existing_sites = await get_col(db, COLLECTION_WEBSITES, is_demo=True).count_documents({})
        if existing_user and existing_sites >= 3:
            return existing_user

    now = datetime.now(timezone.utc)

    # 1. Demo User Account
    demo_user = await get_col(db, COLLECTION_USERS, is_demo=True).find_one({"email": demo_email})
    if not demo_user:
        demo_user_doc = UserDocument(
            name="AppShield Demo Explorer (DEMO)",
            email=demo_email,
            password_hash=hash_password(settings.DEMO_USER_PASSWORD),
            notification_preferences=default_notification_prefs(),
            is_active=True,
        ).model_dump(by_alias=True)
        demo_user_doc["is_demo"] = True
        demo_user_doc["role"] = "demo"
        demo_user_doc["environment"] = "demo"
        await get_col(db, COLLECTION_USERS, is_demo=True).insert_one(demo_user_doc)
        demo_user = demo_user_doc

    uid: ObjectId = demo_user["_id"]

    # 2. 3 Sample Demo Websites (fictional domains, never scanned externally)
    site_specs = [
        {
            "domain": "secure-demo.example",
            "display_url": "https://secure-demo.example",
            "verification_token": "appshield-demo-verified-secure-001",
            "verification_status": "verified",
            "demo_status_label": "Verified (simulated)",
            "security_score": 95.0,
            "score_grade": "Excellent",
            "verified_at": now - timedelta(days=14),
            "last_scan_at": now - timedelta(hours=2),
            "days_ago": 14,
            "ssl": {
                "https_available": True,
                "tls_version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "issuer": "CN=Demo Trusted CA (Simulated)",
                "subject": "CN=secure-demo.example",
                "not_after": (now + timedelta(days=180)).isoformat(),
                "days_until_expiry": 180,
                "chain_valid": True,
                "hostname_matched": True,
                "simulated": True,
            },
            "headers": [
                _header_row(HEADER_SPECS[0], True, "max-age=31536000; includeSubDomains", "passed"),
                _header_row(HEADER_SPECS[1], True, "default-src 'self'; frame-ancestors 'none'", "passed"),
                _header_row(HEADER_SPECS[2], True, "nosniff", "passed"),
                _header_row(HEADER_SPECS[3], True, "DENY", "passed"),
                _header_row(HEADER_SPECS[4], True, "strict-origin-when-cross-origin", "passed"),
                _header_row(HEADER_SPECS[5], True, "camera=(), microphone=(), geolocation=()", "passed"),
            ],
            "cookies": [{"name": "__Host-session", "secure": True, "httponly": True, "samesite": "Strict"}],
            "dns": {
                "A": ["198.51.100.10 (Simulated)"],
                "MX": ["10 mail.secure-demo.example (Simulated)"],
                "TXT": ["v=spf1 include:_spf.secure-demo.example -all (Simulated)"],
                "DMARC": ["v=DMARC1; p=reject; rua=mailto:dmarc@secure-demo.example (Simulated)"],
                "DKIM": ["default: v=DKIM1; k=rsa; p=MIGfMA0... (Simulated)"],
            },
        },
        {
            "domain": "warning-demo.example",
            "display_url": "https://warning-demo.example",
            "verification_token": "appshield-demo-warning-002",
            "verification_status": "verified",
            "demo_status_label": "Demo",
            "security_score": 68.0,
            "score_grade": "Needs Improvement",
            "verified_at": now - timedelta(days=10),
            "last_scan_at": now - timedelta(hours=3),
            "days_ago": 10,
            "ssl": {
                "https_available": True,
                "tls_version": "TLSv1.2",
                "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
                "issuer": "CN=Demo Intermediate CA (Simulated)",
                "subject": "CN=warning-demo.example",
                "not_after": (now + timedelta(days=22)).isoformat(),
                "days_until_expiry": 22,
                "chain_valid": True,
                "hostname_matched": True,
                "simulated": True,
            },
            "headers": [
                _header_row(HEADER_SPECS[0], False, None, "failed"),
                _header_row(HEADER_SPECS[1], False, None, "failed"),
                _header_row(HEADER_SPECS[2], True, "nosniff", "passed"),
                _header_row(HEADER_SPECS[3], True, "SAMEORIGIN", "passed"),
                _header_row(HEADER_SPECS[4], False, None, "failed"),
                _header_row(HEADER_SPECS[5], True, "geolocation=()", "passed"),
            ],
            "cookies": [{"name": "session_id", "secure": True, "httponly": False, "samesite": "Lax"}],
            "dns": {
                "A": ["198.51.100.25 (Simulated)"],
                "MX": ["10 mx.warning-demo.example (Simulated)"],
                "TXT": ["v=spf1 include:_spf.warning-demo.example ~all (Simulated)"],
                "DMARC": [],
                "DKIM": [],
            },
        },
        {
            "domain": "critical-demo.example",
            "display_url": "https://critical-demo.example",
            "verification_token": "appshield-demo-critical-003",
            "verification_status": "verified",
            "demo_status_label": "Demo",
            "security_score": 32.0,
            "score_grade": "Poor",
            "verified_at": now - timedelta(days=7),
            "last_scan_at": now - timedelta(hours=1),
            "days_ago": 7,
            "ssl": {
                "https_available": True,
                "tls_version": "TLSv1.1",
                "cipher": "TLS_RSA_WITH_AES_128_CBC_SHA",
                "issuer": "CN=Untrusted Self-Signed Demo (Simulated)",
                "subject": "CN=wrong-host.example",
                "not_after": (now - timedelta(days=5)).isoformat(),
                "days_until_expiry": -5,
                "chain_valid": False,
                "hostname_matched": False,
                "simulated": True,
            },
            "headers": [
                _header_row(HEADER_SPECS[0], False, None, "failed"),
                _header_row(HEADER_SPECS[1], False, None, "failed"),
                _header_row(HEADER_SPECS[2], False, None, "failed"),
                _header_row(HEADER_SPECS[3], False, None, "failed"),
                _header_row(HEADER_SPECS[4], False, None, "failed"),
                _header_row(HEADER_SPECS[5], False, None, "failed"),
            ],
            "cookies": [{"name": "auth_token", "secure": False, "httponly": False, "samesite": None}],
            "dns": {
                "A": ["198.51.100.99 (Simulated)"],
                "MX": [],
                "TXT": [],
                "DMARC": [],
                "DKIM": [],
            },
        },
    ]

    site_docs: Dict[str, dict] = {}
    for sp in site_specs:
        w_doc = WebsiteDocument(
            user_id=uid,
            domain=sp["domain"],
            display_url=sp["display_url"],
            verification_token=sp["verification_token"],
            verification_method="dns_txt",
            verification_status=sp["verification_status"],
            verified_at=sp["verified_at"],
            created_at=now - timedelta(days=sp["days_ago"]),
            last_scan_at=sp["last_scan_at"],
            security_score=sp["security_score"],
        ).model_dump(by_alias=True)
        w_doc["is_demo"] = True
        w_doc["is_simulated"] = True
        w_doc["environment"] = "demo"
        w_doc["demo_status_label"] = sp["demo_status_label"]
        w_doc["risk_level"] = sp["score_grade"]
        await get_col(db, COLLECTION_WEBSITES, is_demo=True).insert_one(w_doc)
        site_docs[sp["domain"]] = {**sp, "doc": w_doc}

    # 3. 12 Historical Demo Scans (4 scans per website over 6 days)
    historical_scores = {
        "secure-demo.example": [88.0, 91.0, 93.0, 95.0],
        "warning-demo.example": [74.0, 72.0, 70.0, 68.0],
        "critical-demo.example": [44.0, 39.0, 35.0, 32.0],
    }

    latest_scans: Dict[str, dict] = {}
    for domain, scores_list in historical_scores.items():
        sp = site_docs[domain]
        w_doc = sp["doc"]
        for idx, sc_val in enumerate(scores_list):
            is_latest = idx == len(scores_list) - 1
            scan_time = now - timedelta(days=(3 - idx) * 2, hours=1 if domain.startswith("critical") else 2)
            grade = (
                "Excellent" if sc_val >= 90 else "Good" if sc_val >= 75 else "Needs Improvement" if sc_val >= 50 else "Poor"
            )
            cat_counts = {
                "ssl": {"passed": 4 if domain != "critical-demo.example" else 1, "warning": 0, "failed": 0 if domain != "critical-demo.example" else 3, "skipped": 0, "unknown": 0},
                "headers": {"passed": 6 if domain == "secure-demo.example" else (3 if domain == "warning-demo.example" else 0), "warning": 0, "failed": 0 if domain == "secure-demo.example" else (3 if domain == "warning-demo.example" else 6), "skipped": 0, "unknown": 0},
                "cookies": {"passed": 3 if domain == "secure-demo.example" else 1, "warning": 0 if domain == "secure-demo.example" else 2, "failed": 0 if domain != "critical-demo.example" else 1, "skipped": 0, "unknown": 0},
                "http_config": {"passed": 3 if domain == "secure-demo.example" else 2, "warning": 1 if domain != "secure-demo.example" else 0, "failed": 0 if domain != "critical-demo.example" else 1, "skipped": 0, "unknown": 0},
                "dns": {"passed": 3 if domain == "secure-demo.example" else (2 if domain == "warning-demo.example" else 1), "warning": 0, "failed": 0 if domain == "secure-demo.example" else (1 if domain == "warning-demo.example" else 2), "skipped": 1, "unknown": 0},
            }
            cat_scores = _cat_scores(
                ssl_pct=100.0 if domain == "secure-demo.example" else (82.0 if domain == "warning-demo.example" else 20.0),
                hdr_pct=100.0 if domain == "secure-demo.example" else (50.0 if domain == "warning-demo.example" else 0.0),
                cookie_pct=100.0 if domain == "secure-demo.example" else (66.7 if domain == "warning-demo.example" else 25.0),
                http_pct=85.0 if domain == "secure-demo.example" else (70.0 if domain == "warning-demo.example" else 35.0),
                dns_pct=100.0 if domain == "secure-demo.example" else (66.7 if domain == "warning-demo.example" else 33.3),
                counts=cat_counts,
            )
            summary_data = {
                "domain": domain,
                "simulated": True,
                "ssl": sp["ssl"],
                "headers": sp["headers"],
                "cookies": sp["cookies"],
                "dns": sp["dns"],
                "http_config": {
                    "http_redirect": {"checked": True, "http_status": 301 if domain != "critical-demo.example" else 200},
                    "disclosed_headers": {"server": "nginx/1.18.0 (Simulated)"} if domain != "secure-demo.example" else {},
                    "insecure_refs_count": 2 if domain == "critical-demo.example" else 0,
                },
                "scoring_rules": SCORING_RULES_DOC,
            }
            scan_doc = ScanDocument(
                website_id=w_doc["_id"],
                user_id=uid,
                status="completed",
                security_score=sc_val,
                score_grade=grade,
                coverage_percentage=100.0,
                category_scores=cat_scores,
                ssl_results=sp["ssl"],
                header_results=sp["headers"],
                cookie_results=sp["cookies"],
                dns_results=sp["dns"],
                summary_data=summary_data,
                started_at=scan_time - timedelta(seconds=12),
                completed_at=scan_time,
                created_at=scan_time,
            ).model_dump(by_alias=True)
            scan_doc["is_demo"] = True
            scan_doc["is_simulated"] = True
            scan_doc["environment"] = "demo"
            await get_col(db, COLLECTION_SCANS, is_demo=True).insert_one(scan_doc)
            if is_latest:
                latest_scans[domain] = scan_doc

    # 4. Canonical Demo Findings on the 3 Latest Scans
    # Exact target counts across latest scans: 2 Critical, 4 High, 6 Medium (+ Low + Passed)
    def _finding(
        domain: str,
        category: str,
        check_key: str,
        title: str,
        severity: str,
        status: str,
        description: str,
        impact: str,
        recommendation: str,
        evidence: dict,
    ) -> dict:
        sc = latest_scans[domain]
        doc = FindingDocument(
            scan_id=sc["_id"],
            website_id=sc["website_id"],
            user_id=uid,
            category=category,
            check_key=check_key,
            title=title,
            description=description,
            severity=severity,
            status=status,
            evidence={"simulated": True, "security_impact": impact, **evidence},
            recommendation=recommendation,
        ).model_dump(by_alias=True)
        doc["is_demo"] = True
        doc["environment"] = "demo"
        return doc

    demo_findings: List[dict] = [
        # --- secure-demo.example (Low + Passed) ---
        _finding(
            "secure-demo.example",
            "ssl",
            "ssl_certificate_valid",
            "Trusted SSL Certificate & Hostname Match (Simulated)",
            "info",
            "passed",
            "Simulated TLS 1.3 certificate chain is valid and matches secure-demo.example.",
            "Strong transport encryption reduces eavesdropping and tampering risk.",
            None,
            {"tls_version": "TLSv1.3", "days_until_expiry": 180},
        ),
        _finding(
            "secure-demo.example",
            "headers",
            "header_csp",
            "Content-Security-Policy Configured (Simulated)",
            "info",
            "passed",
            "Simulated Content-Security-Policy restricts scripts and frames to trusted origins.",
            "Mitigates Cross-Site Scripting (XSS) and unauthorized framing.",
            None,
            {"header": "Content-Security-Policy", "value": "default-src 'self'"},
        ),
        _finding(
            "secure-demo.example",
            "http_config",
            "http_server_disclosure",
            "Server Version Disclosure (Simulated)",
            "low",
            "warning",
            "Simulated response header exposes minor web server version metadata.",
            "Exposing exact software versions helps attackers fingerprint known CVEs faster.",
            "Disable server version tokens (e.g., 'server_tokens off;' in Nginx).",
            {"header": "Server", "observed": "nginx/1.24.0 (Simulated)"},
        ),
        # --- warning-demo.example (1 High, 4 Medium, Passed) ---
        _finding(
            "warning-demo.example",
            "headers",
            "header_csp",
            "Missing Content-Security-Policy (Simulated)",
            "high",
            "failed",
            "The simulated HTTP response for warning-demo.example omits the Content-Security-Policy header.",
            "Increases browser exposure to Cross-Site Scripting (XSS) and unauthorized script injection.",
            "Add a Content-Security-Policy header starting with default-src 'self' and migrate inline scripts to nonces.",
            {"header": "Content-Security-Policy", "present": False},
        ),
        _finding(
            "warning-demo.example",
            "headers",
            "header_hsts",
            "Missing Strict-Transport-Security (Simulated)",
            "medium",
            "failed",
            "Strict-Transport-Security (HSTS) is missing in simulated headers.",
            "First-time visitors may be vulnerable to SSL-stripping downgrade attacks before redirection.",
            "Enable Strict-Transport-Security: max-age=31536000; includeSubDomains after confirming full HTTPS support.",
            {"header": "Strict-Transport-Security", "present": False},
        ),
        _finding(
            "warning-demo.example",
            "headers",
            "header_referrer_policy",
            "Missing Referrer-Policy (Simulated)",
            "medium",
            "failed",
            "Referrer-Policy header is not configured in simulated response.",
            "Query parameters or internal URL paths could leak in Referer headers to third-party origins.",
            "Set Referrer-Policy: strict-origin-when-cross-origin.",
            {"header": "Referrer-Policy", "present": False},
        ),
        _finding(
            "warning-demo.example",
            "cookies",
            "cookie_httponly_flag",
            "Session Cookie Missing HttpOnly Attribute (Simulated)",
            "medium",
            "warning",
            "Simulated Set-Cookie 'session_id' lacks the HttpOnly flag.",
            "Client-side scripts could read session tokens if an XSS vulnerability exists.",
            "Set HttpOnly on all authentication and session cookies.",
            {"cookie": "session_id", "httponly": False},
        ),
        _finding(
            "warning-demo.example",
            "dns",
            "dns_dmarc",
            "Missing DMARC Record (Simulated)",
            "medium",
            "failed",
            "No DMARC TXT record was found at _dmarc.warning-demo.example (simulated).",
            "Increases risk of domain spoofing and phishing attacks using your domain name.",
            "Publish a DMARC record starting with v=DMARC1; p=quarantine; rua=mailto:security@warning-demo.example.",
            {"queried": "_dmarc.warning-demo.example"},
        ),
        # --- critical-demo.example (2 Critical, 3 High, 2 Medium) ---
        _finding(
            "critical-demo.example",
            "ssl",
            "ssl_expiration",
            "Invalid SSL Certificate Configuration (Simulated)",
            "critical",
            "failed",
            "Simulated SSL certificate expired 5 days ago and is self-signed with a mismatched CN.",
            "Visitors receive severe browser security warnings and traffic is vulnerable to interception.",
            "Deploy a valid CA-signed TLS certificate matching critical-demo.example in Subject Alternative Names (SAN).",
            {"days_until_expiry": -5, "chain_valid": False, "hostname_matched": False},
        ),
        _finding(
            "critical-demo.example",
            "ssl",
            "ssl_tls_version",
            "Deprecated TLS Protocol Negotiated (TLSv1.1) (Simulated)",
            "critical",
            "failed",
            "Simulated endpoint negotiated deprecated TLSv1.1 instead of TLSv1.2/TLSv1.3.",
            "Legacy TLS versions suffer from known cryptographic weaknesses and fail compliance baselines.",
            "Disable TLS 1.0 and TLS 1.1 and enforce TLS 1.2+ with modern AEAD cipher suites.",
            {"tls_version": "TLSv1.1"},
        ),
        _finding(
            "critical-demo.example",
            "headers",
            "header_csp",
            "Missing Content-Security-Policy (Simulated)",
            "high",
            "failed",
            "critical-demo.example has no Content-Security-Policy header configured (simulated).",
            "No browser-enforced guardrails exist against injected scripts or data exfiltration.",
            "Implement a strict Content-Security-Policy header.",
            {"header": "Content-Security-Policy", "present": False},
        ),
        _finding(
            "critical-demo.example",
            "cookies",
            "cookie_secure_flag",
            "Insecure Cookie Configuration (Simulated)",
            "high",
            "failed",
            "Simulated auth_token cookie is missing Secure, HttpOnly, and SameSite attributes.",
            "Authentication cookies can be leaked over plaintext HTTP, stolen via XSS, or abused in CSRF attacks.",
            "Add Secure, HttpOnly, and SameSite=Lax (or Strict) to auth_token.",
            {"cookie": "auth_token", "secure": False, "httponly": False, "samesite": None},
        ),
        _finding(
            "critical-demo.example",
            "http_config",
            "http_to_https_redirect",
            "HTTP Does Not Redirect to HTTPS (Simulated)",
            "high",
            "failed",
            "Plain HTTP returned status 200 without redirecting to HTTPS (simulated).",
            "Users visiting http://critical-demo.example remain on unencrypted connections.",
            "Configure a permanent 301 redirect from HTTP (port 80) to HTTPS (port 443).",
            {"http_status": 200, "redirect_to_https": False},
        ),
        _finding(
            "critical-demo.example",
            "headers",
            "header_hsts",
            "Missing Strict-Transport-Security (Simulated)",
            "medium",
            "failed",
            "Strict-Transport-Security is missing (simulated).",
            "Browsers are not instructed to enforce HTTPS automatically.",
            "Configure Strict-Transport-Security after fixing TLS certificates and HTTPS redirection.",
            {"header": "Strict-Transport-Security", "present": False},
        ),
        _finding(
            "critical-demo.example",
            "dns",
            "dns_spf",
            "Missing SPF & DMARC Email Authentication Records (Simulated)",
            "medium",
            "failed",
            "No SPF (v=spf1) or DMARC record found for critical-demo.example (simulated).",
            "External recipients cannot verify whether emails claiming to be from critical-demo.example are authentic.",
            "Publish an SPF TXT record and a _dmarc TXT policy record.",
            {"spf_present": False, "dmarc_present": False},
        ),
    ]

    await get_col(db, COLLECTION_FINDINGS, is_demo=True).insert_many(demo_findings)

    # 5. Sample Demo Reports (with PDF watermark)
    for domain, sc_doc in latest_scans.items():
        w_doc = site_docs[domain]["doc"]
        site_findings = [f for f in demo_findings if f["scan_id"] == sc_doc["_id"]]
        ai_sum = (
            f"[DEMO / SIMULATED SUMMARY] {domain} achieved a simulated score of "
            f"{sc_doc['security_score']}/100 ({sc_doc['score_grade']}). "
            "Review prioritized findings and remediation steps in this illustrative report."
        )
        paths = write_report_files(w_doc, sc_doc, site_findings, ai_summary=ai_sum, is_demo=True)
        rep_doc = ReportDocument(
            scan_id=sc_doc["_id"],
            website_id=w_doc["_id"],
            user_id=uid,
            report_path=paths["pdf_path"],
            json_path=paths["json_path"],
            report_format="pdf",
            ai_summary=ai_sum,
        ).model_dump(by_alias=True)
        rep_doc["is_demo"] = True
        rep_doc["environment"] = "demo"
        await get_col(db, COLLECTION_REPORTS, is_demo=True).insert_one(rep_doc)

    # 6. Sample Demo Alerts
    demo_alerts = [
        AlertDocument(
            user_id=uid,
            website_id=site_docs["critical-demo.example"]["doc"]["_id"],
            scan_id=latest_scans["critical-demo.example"]["_id"],
            type="ssl_expired",
            severity="critical",
            title="[Demo Event] SSL Certificate Warning on critical-demo.example",
            message="Simulated SSL certificate is expired/invalid and uses deprecated TLSv1.1.",
            is_read=False,
            created_at=now - timedelta(minutes=35),
        ).model_dump(by_alias=True),
        AlertDocument(
            user_id=uid,
            website_id=site_docs["warning-demo.example"]["doc"]["_id"],
            scan_id=latest_scans["warning-demo.example"]["_id"],
            type="critical_finding",
            severity="high",
            title="[Demo Event] New High-Severity Finding on warning-demo.example",
            message="Simulated scan detected missing Content-Security-Policy header.",
            is_read=False,
            created_at=now - timedelta(hours=2),
        ).model_dump(by_alias=True),
        AlertDocument(
            user_id=uid,
            website_id=site_docs["warning-demo.example"]["doc"]["_id"],
            scan_id=latest_scans["warning-demo.example"]["_id"],
            type="score_drop",
            severity="medium",
            title="[Demo Event] Security Score Decreased on warning-demo.example",
            message="Simulated security score declined from 70 to 68 (-2 pts) with upcoming SSL expiry (22 days).",
            is_read=False,
            created_at=now - timedelta(hours=5),
        ).model_dump(by_alias=True),
        AlertDocument(
            user_id=uid,
            website_id=site_docs["secure-demo.example"]["doc"]["_id"],
            scan_id=latest_scans["secure-demo.example"]["_id"],
            type="config_change",
            severity="info",
            title="[Demo Event] Security Configuration Improvement on secure-demo.example",
            message="Simulated posture improved from 93 to 95 after enabling Permissions-Policy.",
            is_read=True,
            created_at=now - timedelta(days=1),
        ).model_dump(by_alias=True),
    ]
    for a in demo_alerts:
        a["is_demo"] = True
        a["environment"] = "demo"
    await get_col(db, COLLECTION_ALERTS, is_demo=True).insert_many(demo_alerts)

    # 7. Demo Schedules
    for dom, freq in [("secure-demo.example", "weekly"), ("warning-demo.example", "daily")]:
        sch_doc = ScanScheduleDocument(
            user_id=uid,
            website_id=site_docs[dom]["doc"]["_id"],
            frequency=freq,
            enabled=True,
            next_scan_at=now + timedelta(days=1 if freq == "daily" else 7),
            last_run_at=site_docs[dom]["doc"]["last_scan_at"],
        ).model_dump(by_alias=True)
        sch_doc["is_demo"] = True
        sch_doc["environment"] = "demo"
        await get_col(db, COLLECTION_SCAN_SCHEDULES, is_demo=True).insert_one(sch_doc)

    # 8. Starter Demo AI Conversation
    convo_doc = AIConversationDocument(
        user_id=uid,
        website_id=site_docs["critical-demo.example"]["doc"]["_id"],
        scan_id=latest_scans["critical-demo.example"]["_id"],
        question="Why is my security score low?",
        answer=(
            "[DEMO PREDEFINED EVIDENCE SUMMARY]\n"
            "In this simulated assessment for critical-demo.example (Score: 32/100 - Poor), the score is low because:\n"
            "1. **[CRITICAL]** Invalid/expired SSL certificate configuration & deprecated TLSv1.1.\n"
            "2. **[HIGH]** Missing Content-Security-Policy, insecure `auth_token` cookie flags, and HTTP not redirecting to HTTPS.\n"
            "3. **[MEDIUM]** Missing HSTS and SPF/DMARC DNS authentication records.\n\n"
            "*Note: This is illustrative simulated demo data, not a live scan or penetration test.*"
        ),
        provider_used="demo-predefined",
    ).model_dump(by_alias=True)
    convo_doc["is_demo"] = True
    convo_doc["environment"] = "demo"
    await get_col(db, COLLECTION_AI_CONVERSATIONS, is_demo=True).insert_one(convo_doc)

    return demo_user
