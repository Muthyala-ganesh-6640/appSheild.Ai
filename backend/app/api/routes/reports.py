from pathlib import Path
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase

from app.api.deps import get_current_user
from app.database.mongodb import (
    COLLECTION_FINDINGS,
    COLLECTION_REPORTS,
    COLLECTION_SCANS,
    COLLECTION_WEBSITES,
    get_col,
    get_database,
)
from app.database.objectid import parse_object_id
from app.reports.generator import build_report_payload, write_report_files
from app.schemas.dashboard import ReportResponse

router = APIRouter(prefix="/reports", tags=["Reports"])


async def _ensure_report_files(report: dict, scan: dict, website: dict, db: AsyncDatabase, is_demo: bool = False) -> None:
    pdf_exists = report.get("report_path") and Path(report["report_path"]).exists()
    json_exists = report.get("json_path") and Path(report["json_path"]).exists()
    if not (pdf_exists and json_exists):
        findings = await get_col(db, COLLECTION_FINDINGS, is_demo).find({"scan_id": scan["_id"]}).to_list(length=500)
        comparison = (scan.get("summary_data") or {}).get("comparison") if scan.get("summary_data") else None
        paths = write_report_files(
            website,
            scan,
            findings,
            ai_summary=report.get("ai_summary"),
            comparison=comparison,
            is_demo=is_demo,
        )
        await get_col(db, COLLECTION_REPORTS, is_demo).update_one(
            {"_id": report["_id"]},
            {"$set": {"report_path": paths["pdf_path"], "json_path": paths["json_path"]}},
        )
        report["report_path"] = paths["pdf_path"]
        report["json_path"] = paths["json_path"]


@router.get("", response_model=List[ReportResponse])
async def list_reports(
    website_id: Optional[str] = Query(default=None),
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    filt: dict = {"user_id": current_user["_id"]}
    if website_id is not None:
        filt["website_id"] = parse_object_id(website_id, "Website")

    reports = await get_col(db, COLLECTION_REPORTS, is_demo).find(filt).sort("created_at", DESCENDING).to_list(length=200)
    if not reports:
        return []

    scan_ids = list({r["scan_id"] for r in reports})
    site_ids = list({r["website_id"] for r in reports if r.get("website_id")})
    scans = await get_col(db, COLLECTION_SCANS, is_demo).find({"_id": {"$in": scan_ids}}).to_list(length=len(scan_ids))
    scan_map = {s["_id"]: s for s in scans}
    sites = await get_col(db, COLLECTION_WEBSITES, is_demo).find({"_id": {"$in": site_ids}}).to_list(length=len(site_ids) or 1)
    site_map = {w["_id"]: w for w in sites}

    results: List[ReportResponse] = []
    for rep in reports:
        sc = scan_map.get(rep["scan_id"]) or {}
        w_id = rep.get("website_id") or sc.get("website_id")
        site = site_map.get(w_id) or {}
        results.append(
            ReportResponse(
                id=str(rep["_id"]),
                scan_id=str(rep["scan_id"]),
                website_id=str(w_id) if w_id else None,
                website_domain=site.get("domain"),
                security_score=sc.get("security_score"),
                coverage_percentage=sc.get("coverage_percentage"),
                report_format=rep.get("report_format", "pdf"),
                ai_summary=rep.get("ai_summary"),
                created_at=rep["created_at"],
            )
        )
    return results


@router.get("/{report_id}", response_model=ReportResponse)
async def get_report(
    report_id: str,
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    rep_oid = parse_object_id(report_id, "Report")
    rep = await get_col(db, COLLECTION_REPORTS, is_demo).find_one({"_id": rep_oid, "user_id": current_user["_id"]})
    if not rep:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    sc = await get_col(db, COLLECTION_SCANS, is_demo).find_one({"_id": rep["scan_id"], "user_id": current_user["_id"]})
    if not sc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Associated scan not found.")
    site = await get_col(db, COLLECTION_WEBSITES, is_demo).find_one({"_id": sc["website_id"], "user_id": current_user["_id"]})
    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Associated website not found.")

    findings = await get_col(db, COLLECTION_FINDINGS, is_demo).find({"scan_id": sc["_id"]}).to_list(length=500)
    comparison = (sc.get("summary_data") or {}).get("comparison") if sc.get("summary_data") else None
    payload = build_report_payload(site, sc, findings, ai_summary=rep.get("ai_summary"), comparison=comparison, is_demo=is_demo)

    return ReportResponse(
        id=str(rep["_id"]),
        scan_id=str(rep["scan_id"]),
        website_id=str(site["_id"]),
        website_domain=site["domain"],
        security_score=sc.get("security_score"),
        coverage_percentage=sc.get("coverage_percentage"),
        report_format=rep.get("report_format", "pdf"),
        ai_summary=rep.get("ai_summary"),
        created_at=rep["created_at"],
        report_data=payload,
    )


@router.get("/{report_id}/download")
async def download_report(
    report_id: str,
    format: Literal["pdf", "json"] = Query(default="pdf"),
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    rep_oid = parse_object_id(report_id, "Report")
    rep = await get_col(db, COLLECTION_REPORTS, is_demo).find_one({"_id": rep_oid, "user_id": current_user["_id"]})
    if not rep:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    sc = await get_col(db, COLLECTION_SCANS, is_demo).find_one({"_id": rep["scan_id"], "user_id": current_user["_id"]})
    site = await get_col(db, COLLECTION_WEBSITES, is_demo).find_one({"_id": sc["website_id"], "user_id": current_user["_id"]}) if sc else None
    if not sc or not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Associated scan or website not found.")

    await _ensure_report_files(rep, sc, site, db, is_demo=is_demo)

    prefix = "appshield-demo" if is_demo else "appshield"
    if format == "json":
        return FileResponse(
            path=rep["json_path"],
            media_type="application/json",
            filename=f"{prefix}-{site['domain']}-scan-{sc['_id']}.json",
        )
    return FileResponse(
        path=rep["report_path"],
        media_type="application/pdf",
        filename=f"{prefix}-{site['domain']}-scan-{sc['_id']}.pdf",
    )
