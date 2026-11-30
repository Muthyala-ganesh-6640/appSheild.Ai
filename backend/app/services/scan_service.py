import asyncio
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from bson import ObjectId
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase

from app.database.mongodb import (
    COLLECTION_FINDINGS,
    COLLECTION_REPORTS,
    COLLECTION_SCANS,
    COLLECTION_USERS,
    COLLECTION_WEBSITES,
)
from app.models.documents import FindingDocument, ReportDocument
from app.reports.generator import write_report_files
from app.scanners.engine import execute_security_scan
from app.services.alert_service import create_alert


def compute_scan_comparison(
    current_scan: Dict[str, Any],
    current_findings: List[Dict[str, Any]],
    previous_scan: Optional[Dict[str, Any]],
    previous_findings: Optional[List[Dict[str, Any]]],
) -> Optional[Dict[str, Any]]:
    if not previous_scan or str(previous_scan["_id"]) == str(current_scan["_id"]):
        return None

    prev_findings = previous_findings or []
    curr_issues = {f["check_key"]: f for f in current_findings if f.get("status") in {"failed", "warning"}}
    prev_issues = {f["check_key"]: f for f in prev_findings if f.get("status") in {"failed", "warning"}}

    newly_introduced = [
        {
            "check_key": k,
            "title": f["title"],
            "severity": f["severity"],
            "status": f["status"],
        }
        for k, f in curr_issues.items()
        if k not in prev_issues
    ]
    resolved = [
        {
            "check_key": k,
            "title": f["title"],
            "severity": f["severity"],
        }
        for k, f in prev_issues.items()
        if k not in curr_issues
    ]

    score_delta = None
    if current_scan.get("security_score") is not None and previous_scan.get("security_score") is not None:
        score_delta = round(current_scan["security_score"] - previous_scan["security_score"], 1)

    curr_ssl = current_scan.get("ssl_results") or (current_scan.get("summary_data") or {}).get("ssl") or {}
    prev_ssl = previous_scan.get("ssl_results") or (previous_scan.get("summary_data") or {}).get("ssl") or {}
    cert_changed = (
        curr_ssl.get("not_after") != prev_ssl.get("not_after")
        or curr_ssl.get("issuer") != prev_ssl.get("issuer")
    ) and bool(curr_ssl.get("not_after") or prev_ssl.get("not_after"))

    curr_hdrs = {
        h.get("header_name"): (h.get("present"), h.get("current_value"))
        for h in (current_scan.get("header_results") or (current_scan.get("summary_data") or {}).get("headers") or [])
    }
    prev_hdrs = {
        h.get("header_name"): (h.get("present"), h.get("current_value"))
        for h in (previous_scan.get("header_results") or (previous_scan.get("summary_data") or {}).get("headers") or [])
    }
    header_changes = []
    for name in set(curr_hdrs.keys()) | set(prev_hdrs.keys()):
        if curr_hdrs.get(name) != prev_hdrs.get(name):
            header_changes.append(
                {
                    "header": name,
                    "previous": prev_hdrs.get(name),
                    "current": curr_hdrs.get(name),
                }
            )

    prev_completed = previous_scan.get("completed_at")
    return {
        "previous_scan_id": str(previous_scan["_id"]),
        "previous_completed_at": prev_completed.isoformat() if hasattr(prev_completed, "isoformat") else prev_completed,
        "previous_score": previous_scan.get("security_score"),
        "current_score": current_scan.get("security_score"),
        "score_delta": score_delta,
        "newly_introduced_issues": newly_introduced,
        "resolved_issues": resolved,
        "certificate_changed": cert_changed,
        "header_changes": header_changes,
    }


async def _evaluate_and_create_alerts(
    db: AsyncDatabase,
    user: Dict[str, Any],
    website: Dict[str, Any],
    scan: Dict[str, Any],
    findings: List[Dict[str, Any]],
    comparison: Optional[Dict[str, Any]],
) -> None:
    ssl_meta = scan.get("ssl_results") or (scan.get("summary_data") or {}).get("ssl") or {}
    days_left = ssl_meta.get("days_until_expiry")
    domain = website["domain"]
    scan_id = scan["_id"]
    website_id = website["_id"]

    if isinstance(days_left, int):
        if days_left < 0:
            await create_alert(
                db,
                user,
                website_id,
                "ssl_expired",
                "critical",
                f"SSL Certificate Expired for {domain}",
                f"The SSL certificate for {domain} expired {abs(days_left)} day(s) ago.",
                scan_id=scan_id,
            )
        elif days_left <= 30:
            sev = "high" if days_left <= 14 else "medium"
            await create_alert(
                db,
                user,
                website_id,
                "ssl_expiring",
                sev,
                f"SSL Certificate Expiring Soon for {domain}",
                f"The SSL certificate for {domain} expires in {days_left} day(s).",
                scan_id=scan_id,
            )

    critical_failed = [f for f in findings if f.get("status") == "failed" and f.get("severity") == "critical"]
    if critical_failed:
        titles = ", ".join(f["title"] for f in critical_failed[:3])
        await create_alert(
            db,
            user,
            website_id,
            "critical_finding",
            "critical",
            f"Critical Security Issue(s) Detected on {domain}",
            f"Scan {scan_id} identified {len(critical_failed)} critical issue(s): {titles}.",
            scan_id=scan_id,
        )

    if comparison:
        delta = comparison.get("score_delta")
        if isinstance(delta, (int, float)) and delta <= -5.0:
            await create_alert(
                db,
                user,
                website_id,
                "score_drop",
                "high" if delta <= -15 else "medium",
                f"Security Score Decreased on {domain}",
                f"Security score dropped by {abs(delta)} points (from {comparison['previous_score']} to {comparison['current_score']}).",
                scan_id=scan_id,
            )

        new_issues = comparison.get("newly_introduced_issues") or []
        header_changes = comparison.get("header_changes") or []
        if new_issues or header_changes or comparison.get("certificate_changed"):
            parts = []
            if new_issues:
                parts.append(f"{len(new_issues)} newly introduced issue(s)")
            if header_changes:
                parts.append(f"{len(header_changes)} security header change(s)")
            if comparison.get("certificate_changed"):
                parts.append("SSL certificate metadata changed")
            await create_alert(
                db,
                user,
                website_id,
                "config_change",
                "medium" if new_issues else "info",
                f"Security Configuration Change on {domain}",
                f"Detected changes since Scan {comparison['previous_scan_id']}: {', '.join(parts)}.",
                scan_id=scan_id,
            )


async def run_scan_job(
    db: AsyncDatabase,
    scan_id: ObjectId,
    https_port: int = 443,
    http_port: int = 80,
    allow_private: Optional[bool] = None,
    allowed_ports_override=None,
    client_override=None,
    skip_ssl: bool = False,
    skip_dns: bool = False,
    is_scheduled: bool = False,
) -> Optional[Dict[str, Any]]:
    """Execute a queued scan asynchronously and persist findings, reports, and alerts in MongoDB."""
    scan = await db[COLLECTION_SCANS].find_one({"_id": scan_id})
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")

    website = await db[COLLECTION_WEBSITES].find_one({"_id": scan["website_id"]})
    user = await db[COLLECTION_USERS].find_one({"_id": scan["user_id"]})

    if not website or not user:
        await db[COLLECTION_SCANS].update_one(
            {"_id": scan_id},
            {
                "$set": {
                    "status": "failed",
                    "error_message": "Associated website or user no longer exists.",
                    "completed_at": datetime.now(timezone.utc),
                }
            },
        )
        return await db[COLLECTION_SCANS].find_one({"_id": scan_id})

    if website.get("verification_status") != "verified":
        await db[COLLECTION_SCANS].update_one(
            {"_id": scan_id},
            {
                "$set": {
                    "status": "failed",
                    "error_message": "Domain ownership is not verified. Unauthorized scan aborted.",
                    "completed_at": datetime.now(timezone.utc),
                }
            },
        )
        return await db[COLLECTION_SCANS].find_one({"_id": scan_id})

    previous_scan = await db[COLLECTION_SCANS].find_one(
        {
            "website_id": website["_id"],
            "status": "completed",
            "_id": {"$ne": scan_id},
        },
        sort=[("completed_at", DESCENDING), ("_id", DESCENDING)],
    )
    previous_findings: List[Dict[str, Any]] = []
    if previous_scan:
        previous_findings = await db[COLLECTION_FINDINGS].find({"scan_id": previous_scan["_id"]}).to_list(length=500)

    await db[COLLECTION_SCANS].update_one({"_id": scan_id}, {"$set": {"status": "running"}})

    try:
        result = await asyncio.to_thread(
            execute_security_scan,
            domain=website["domain"],
            https_port=https_port,
            http_port=http_port,
            allow_private=allow_private,
            allowed_ports_override=allowed_ports_override,
            client_override=client_override,
            skip_ssl=skip_ssl,
            skip_dns=skip_dns,
        )

        finding_docs: List[Dict[str, Any]] = []
        for chk in result["checks"]:
            f_doc = FindingDocument(
                scan_id=scan_id,
                website_id=website["_id"],
                user_id=user["_id"],
                category=chk.category,
                check_key=chk.check_key,
                title=chk.title,
                description=chk.description,
                severity=chk.severity,
                status=chk.status,
                evidence=chk.evidence,
                recommendation=chk.recommendation,
            ).model_dump(by_alias=True)
            finding_docs.append(f_doc)

        if finding_docs:
            await db[COLLECTION_FINDINGS].insert_many(finding_docs)

        now = datetime.now(timezone.utc)
        summary_data = result["summary_data"]
        scan_update: Dict[str, Any] = {
            "status": "completed",
            "security_score": result["security_score"],
            "score_grade": result["score_grade"],
            "coverage_percentage": result["coverage_percentage"],
            "category_scores": result["category_scores"],
            "ssl_results": summary_data.get("ssl"),
            "header_results": summary_data.get("headers"),
            "cookie_results": summary_data.get("cookies"),
            "dns_results": summary_data.get("dns"),
            "summary_data": summary_data,
            "completed_at": now,
        }

        updated_scan = {**scan, **scan_update}
        comparison = compute_scan_comparison(updated_scan, finding_docs, previous_scan, previous_findings)
        if comparison:
            summary_copy = dict(summary_data)
            summary_copy["comparison"] = comparison
            scan_update["summary_data"] = summary_copy
            updated_scan["summary_data"] = summary_copy

        await db[COLLECTION_SCANS].update_one({"_id": scan_id}, {"$set": scan_update})
        await db[COLLECTION_WEBSITES].update_one(
            {"_id": website["_id"]},
            {
                "$set": {
                    "last_scan_at": now,
                    "security_score": result["security_score"],
                    "updated_at": now,
                }
            },
        )

        paths = write_report_files(website, updated_scan, finding_docs, comparison=comparison)
        report_doc = ReportDocument(
            scan_id=scan_id,
            website_id=website["_id"],
            user_id=user["_id"],
            report_path=paths["pdf_path"],
            json_path=paths["json_path"],
            report_format="pdf",
            ai_summary=None,
        ).model_dump(by_alias=True)
        await db[COLLECTION_REPORTS].insert_one(report_doc)

        await _evaluate_and_create_alerts(db, user, website, updated_scan, finding_docs, comparison)
        return await db[COLLECTION_SCANS].find_one({"_id": scan_id})

    except Exception as exc:
        now = datetime.now(timezone.utc)
        await db[COLLECTION_SCANS].update_one(
            {"_id": scan_id},
            {
                "$set": {
                    "status": "failed",
                    "error_message": str(exc),
                    "completed_at": now,
                }
            },
        )
        if is_scheduled and user and website:
            await create_alert(
                db,
                user,
                website["_id"],
                "scan_failed",
                "high",
                f"Scheduled Scan Failed for {website['domain']}",
                f"Automated scan {scan_id} failed with error: {exc}",
                scan_id=scan_id,
            )
        return await db[COLLECTION_SCANS].find_one({"_id": scan_id})
