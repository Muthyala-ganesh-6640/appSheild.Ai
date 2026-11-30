from collections import defaultdict
from typing import Dict, List

from bson import ObjectId
from fastapi import APIRouter, Depends
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase

from app.api.deps import get_current_user
from app.database.mongodb import (
    COLLECTION_ALERTS,
    COLLECTION_FINDINGS,
    COLLECTION_SCANS,
    COLLECTION_WEBSITES,
    get_col,
    get_database,
)
from app.schemas.dashboard import (
    DashboardSummaryResponse,
    DashboardTrendsResponse,
    SeverityCount,
    StatusCount,
    TrendPoint,
    WebsiteComparisonItem,
)

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


async def _latest_completed_scans_by_website(
    db: AsyncDatabase,
    user_id: ObjectId,
    is_demo: bool = False,
) -> Dict[ObjectId, dict]:
    pipeline = [
        {"$match": {"user_id": user_id, "status": "completed"}},
        {"$sort": {"completed_at": -1, "_id": -1}},
        {"$group": {"_id": "$website_id", "latest_scan": {"$first": "$$ROOT"}}},
    ]
    rows = await (await get_col(db, COLLECTION_SCANS, is_demo).aggregate(pipeline)).to_list(length=1000)
    return {r["_id"]: r["latest_scan"] for r in rows}


@router.get("/summary", response_model=DashboardSummaryResponse)
async def get_dashboard_summary(
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    uid = current_user["_id"]

    websites_col = get_col(db, COLLECTION_WEBSITES, is_demo)
    scans_col = get_col(db, COLLECTION_SCANS, is_demo)
    findings_col = get_col(db, COLLECTION_FINDINGS, is_demo)
    alerts_col = get_col(db, COLLECTION_ALERTS, is_demo)

    websites = await websites_col.find({"user_id": uid}).sort("created_at", DESCENDING).to_list(length=1000)
    total_websites = len(websites)
    if is_demo:
        verified_websites = sum(1 for w in websites if w.get("demo_status_label") == "Verified (simulated)")
    else:
        verified_websites = sum(1 for w in websites if w.get("verification_status") == "verified")

    total_scans = await scans_col.count_documents({"user_id": uid})
    active_scans = await scans_col.count_documents({"user_id": uid, "status": {"$in": ["queued", "running"]}})

    latest_by_site = await _latest_completed_scans_by_website(db, uid, is_demo=is_demo)
    scores = [s["security_score"] for s in latest_by_site.values() if s.get("security_score") is not None]
    average_score = round(sum(scores) / len(scores), 1) if scores else None

    latest_scan_ids = [s["_id"] for s in latest_by_site.values()]
    critical_issues = 0
    high_issues = 0
    medium_issues = 0
    recommendations: List[str] = []
    critical_by_site: Dict[ObjectId, int] = defaultdict(int)

    if latest_scan_ids:
        sev_pipeline = [
            {
                "$match": {
                    "scan_id": {"$in": latest_scan_ids},
                    "user_id": uid,
                    "status": {"$in": ["failed", "warning"]},
                }
            },
            {"$group": {"_id": {"website_id": "$website_id", "severity": "$severity"}, "count": {"$sum": 1}}},
        ]
        sev_rows = await (await findings_col.aggregate(sev_pipeline)).to_list(length=1000)
        for row in sev_rows:
            sev = row["_id"]["severity"]
            cnt = row["count"]
            if sev == "critical":
                critical_issues += cnt
                critical_by_site[row["_id"]["website_id"]] += cnt
            elif sev == "high":
                high_issues += cnt
            elif sev == "medium":
                medium_issues += cnt

        latest_issues = await findings_col.find(
            {
                "scan_id": {"$in": latest_scan_ids},
                "user_id": uid,
                "status": {"$in": ["failed", "warning"]},
            }
        ).to_list(length=500)
        seen_recs = set()
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for f in sorted(latest_issues, key=lambda x: sev_order.get(x.get("severity", "info"), 4)):
            rec = f.get("recommendation")
            if rec and rec not in seen_recs:
                seen_recs.add(rec)
                recommendations.append(rec)
                if len(recommendations) >= 5:
                    break

    open_alerts = await alerts_col.count_documents({"user_id": uid, "is_read": False})
    recent_alerts_rows = (
        await alerts_col
        .find({"user_id": uid})
        .sort("created_at", DESCENDING)
        .limit(5)
        .to_list(length=5)
    )
    recent_scans_rows = (
        await scans_col
        .find({"user_id": uid})
        .sort([("started_at", DESCENDING), ("_id", DESCENDING)])
        .limit(6)
        .to_list(length=6)
    )

    site_domain_map = {w["_id"]: w["domain"] for w in websites}

    recent_scans = [
        {
            "id": str(s["_id"]),
            "website_id": str(s["website_id"]),
            "domain": site_domain_map.get(s["website_id"], "unknown"),
            "status": s["status"],
            "security_score": s.get("security_score"),
            "score_grade": s.get("score_grade"),
            "coverage_percentage": s.get("coverage_percentage"),
            "started_at": s["started_at"].isoformat(),
            "completed_at": s["completed_at"].isoformat() if s.get("completed_at") else None,
        }
        for s in recent_scans_rows
    ]

    recent_alerts = [
        {
            "id": str(a["_id"]),
            "website_id": str(a["website_id"]),
            "domain": site_domain_map.get(a["website_id"], "unknown"),
            "type": a["type"],
            "severity": a["severity"],
            "title": a.get("title", a["type"]),
            "message": a["message"],
            "is_read": a["is_read"],
            "created_at": a["created_at"].isoformat(),
        }
        for a in recent_alerts_rows
    ]

    website_overview: List[WebsiteComparisonItem] = []
    for w in websites:
        ls = latest_by_site.get(w["_id"])
        website_overview.append(
            WebsiteComparisonItem(
                website_id=str(w["_id"]),
                domain=w["domain"],
                verification_status=w.get("demo_status_label") or w["verification_status"],
                latest_score=ls.get("security_score") if ls else None,
                coverage_percentage=ls.get("coverage_percentage") if ls else None,
                critical_issues=critical_by_site.get(w["_id"], 0),
                last_scan_at=(ls.get("completed_at") or ls.get("started_at")) if ls else None,
            )
        )

    return DashboardSummaryResponse(
        total_websites=total_websites,
        verified_websites=verified_websites,
        total_scans=total_scans,
        average_security_score=average_score,
        critical_issues=critical_issues,
        high_issues=high_issues,
        medium_issues=medium_issues,
        open_alerts=open_alerts,
        is_demo=is_demo,
        recent_scans=recent_scans,
        recent_alerts=recent_alerts,
        website_overview=website_overview,
        recommendations=recommendations,
        active_scans=active_scans,
    )


@router.get("/trends", response_model=DashboardTrendsResponse)
async def get_dashboard_trends(
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    uid = current_user["_id"]

    scans_col = get_col(db, COLLECTION_SCANS, is_demo)
    findings_col = get_col(db, COLLECTION_FINDINGS, is_demo)
    websites_col = get_col(db, COLLECTION_WEBSITES, is_demo)

    trend_pipeline = [
        {"$match": {"user_id": uid}},
        {
            "$addFields": {
                "effective_date": {
                    "$dateToString": {
                        "format": "%Y-%m-%d",
                        "date": {"$ifNull": ["$completed_at", "$started_at"]},
                    }
                }
            }
        },
        {
            "$group": {
                "_id": "$effective_date",
                "scan_count": {"$sum": 1},
                "avg_score": {
                    "$avg": {
                        "$cond": [
                            {"$eq": ["$status", "completed"]},
                            "$security_score",
                            None,
                        ]
                    }
                },
            }
        },
        {"$sort": {"_id": 1}},
        {"$limit": 14},
    ]
    trend_rows = await (await scans_col.aggregate(trend_pipeline)).to_list(length=14)
    score_trend = [
        TrendPoint(
            date=r["_id"],
            average_score=round(r["avg_score"], 1) if r.get("avg_score") is not None else None,
            scan_count=r["scan_count"],
        )
        for r in trend_rows
    ]

    latest_by_site = await _latest_completed_scans_by_website(db, uid, is_demo=is_demo)
    latest_scan_ids = [s["_id"] for s in latest_by_site.values()]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    status_counts = {"passed": 0, "warning": 0, "failed": 0, "skipped": 0, "unknown": 0}

    if latest_scan_ids:
        status_pipeline = [
            {"$match": {"scan_id": {"$in": latest_scan_ids}, "user_id": uid}},
            {"$group": {"_id": "$status", "count": {"$sum": 1}}},
        ]
        for row in await (await findings_col.aggregate(status_pipeline)).to_list(length=10):
            if row["_id"] in status_counts:
                status_counts[row["_id"]] = row["count"]

        sev_pipeline = [
            {
                "$match": {
                    "scan_id": {"$in": latest_scan_ids},
                    "user_id": uid,
                    "status": {"$in": ["failed", "warning"]},
                }
            },
            {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
        ]
        for row in await (await findings_col.aggregate(sev_pipeline)).to_list(length=10):
            if row["_id"] in sev_counts:
                sev_counts[row["_id"]] = row["count"]

    websites = await websites_col.find({"user_id": uid}).to_list(length=1000)
    comparison = []
    for w in websites:
        ls = latest_by_site.get(w["_id"])
        comparison.append(
            WebsiteComparisonItem(
                website_id=str(w["_id"]),
                domain=w["domain"],
                verification_status=w.get("demo_status_label") or w["verification_status"],
                latest_score=ls.get("security_score") if ls else None,
                coverage_percentage=ls.get("coverage_percentage") if ls else None,
                critical_issues=0,
                last_scan_at=(ls.get("completed_at") or ls.get("started_at")) if ls else None,
            )
        )

    return DashboardTrendsResponse(
        score_trend=score_trend,
        vulnerabilities_by_severity=[
            SeverityCount(severity=k, count=v) for k, v in sev_counts.items() if k != "info" or v > 0
        ],
        check_distribution=[StatusCount(status=k, count=v) for k, v in status_counts.items()],
        website_comparison=comparison,
        scan_activity=score_trend,
    )
