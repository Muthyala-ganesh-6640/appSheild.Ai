from typing import List, Optional

from bson import ObjectId
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pymongo import ASCENDING, DESCENDING
from pymongo.asynchronous.database import AsyncDatabase

from app.api.deps import get_current_user, require_production_user
from app.core.config import get_settings
from app.core.rate_limit import scan_rate_limiter
from app.database.mongodb import (
    COLLECTION_FINDINGS,
    COLLECTION_SCANS,
    COLLECTION_WEBSITES,
    get_col,
    get_database,
    mongo_manager,
)
from app.database.objectid import parse_object_id, serialize_doc
from app.models.documents import ScanDocument
from app.schemas.scan import FindingResponse, PaginatedScansResponse, ScanDetailResponse, ScanResponse
from app.services.scan_service import run_scan_job

router = APIRouter(prefix="/scans", tags=["Security Scans"])


async def _execute_scan_bg(scan_id: ObjectId) -> None:
    if mongo_manager.db is not None:
        await run_scan_job(mongo_manager.db, scan_id)


def _to_scan_response(scan: dict, domain: Optional[str] = None) -> ScanResponse:
    s = serialize_doc(scan)
    return ScanResponse(
        id=s["id"],
        website_id=s["website_id"],
        website_domain=domain or s.get("website_domain"),
        status=s["status"],
        security_score=s.get("security_score"),
        score_grade=s.get("score_grade"),
        coverage_percentage=s.get("coverage_percentage"),
        category_scores=s.get("category_scores"),
        ssl_results=s.get("ssl_results"),
        header_results=s.get("header_results"),
        cookie_results=s.get("cookie_results"),
        dns_results=s.get("dns_results"),
        summary_data=s.get("summary_data"),
        error_message=s.get("error_message"),
        started_at=s["started_at"],
        completed_at=s.get("completed_at"),
        created_at=s.get("created_at"),
    )


@router.post("/{website_id}", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
async def start_scan(
    website_id: str,
    background_tasks: BackgroundTasks,
    sync: bool = Query(default=False, description="Run scan synchronously before returning"),
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    site_oid = parse_object_id(website_id, "Website")
    website = await db[COLLECTION_WEBSITES].find_one({"_id": site_oid, "user_id": current_user["_id"]})
    if not website:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website not found.")

    if website.get("verification_status") != "verified":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Domain ownership must be verified via DNS TXT or .well-known file before scanning.",
        )

    active = await db[COLLECTION_SCANS].find_one(
        {"website_id": site_oid, "status": {"$in": ["queued", "running"]}}
    )
    if active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A scan ({active['_id']}) is already in progress for {website['domain']}.",
        )

    settings = get_settings()
    allowed, retry_after = scan_rate_limiter.check_and_record(
        f"scan:domain:{website_id}",
        max_requests=3,
        window_seconds=max(30, settings.SCAN_MIN_INTERVAL_SECONDS),
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Per-domain scan rate limit reached. Please wait {retry_after} seconds before rescanning {website['domain']}.",
        )

    scan_doc = ScanDocument(
        website_id=site_oid,
        user_id=current_user["_id"],
        status="queued",
    ).model_dump(by_alias=True)
    scan_doc["environment"] = "production"
    scan_doc["is_demo"] = False
    await db[COLLECTION_SCANS].insert_one(scan_doc)

    if sync:
        scan_doc = await run_scan_job(db, scan_doc["_id"])
        if not scan_doc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan could not complete because the website or scan record was deleted.",
            )
    else:
        background_tasks.add_task(_execute_scan_bg, scan_doc["_id"])

    return _to_scan_response(scan_doc, domain=website["domain"])


@router.get("", response_model=PaginatedScansResponse)
async def list_scans(
    website_id: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    filt: dict = {"user_id": current_user["_id"]}
    if website_id is not None:
        filt["website_id"] = parse_object_id(website_id, "Website")
    if status_filter:
        filt["status"] = status_filter

    scans_col = get_col(db, COLLECTION_SCANS, is_demo)
    sites_col = get_col(db, COLLECTION_WEBSITES, is_demo)

    total = await scans_col.count_documents(filt)
    scans = (
        await scans_col
        .find(filt)
        .sort([("started_at", DESCENDING), ("_id", DESCENDING)])
        .skip((page - 1) * page_size)
        .limit(page_size)
        .to_list(length=page_size)
    )

    site_ids = list({s["website_id"] for s in scans})
    sites = await sites_col.find({"_id": {"$in": site_ids}}).to_list(length=len(site_ids) or 1)
    domain_map = {s["_id"]: s["domain"] for s in sites}

    return PaginatedScansResponse(
        items=[_to_scan_response(s, domain=domain_map.get(s["website_id"])) for s in scans],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{scan_id}", response_model=ScanDetailResponse)
async def get_scan_detail(
    scan_id: str,
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    scan_oid = parse_object_id(scan_id, "Scan")
    scan = await get_col(db, COLLECTION_SCANS, is_demo).find_one({"_id": scan_oid, "user_id": current_user["_id"]})
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    website = await get_col(db, COLLECTION_WEBSITES, is_demo).find_one({"_id": scan["website_id"]})
    findings = (
        await get_col(db, COLLECTION_FINDINGS, is_demo)
        .find({"scan_id": scan_oid, "user_id": current_user["_id"]})
        .sort("_id", ASCENDING)
        .to_list(length=500)
    )
    comparison = (scan.get("summary_data") or {}).get("comparison") if scan.get("summary_data") else None

    base = _to_scan_response(scan, domain=website["domain"] if website else None).model_dump()
    return ScanDetailResponse(
        **base,
        findings=[FindingResponse(**serialize_doc(f)) for f in findings],
        comparison=comparison,
    )


@router.get("/{scan_id}/findings", response_model=List[FindingResponse])
async def get_scan_findings(
    scan_id: str,
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    scan_oid = parse_object_id(scan_id, "Scan")
    scan = await get_col(db, COLLECTION_SCANS, is_demo).find_one({"_id": scan_oid, "user_id": current_user["_id"]})
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    filt: dict = {"scan_id": scan_oid, "user_id": current_user["_id"]}
    if severity:
        filt["severity"] = severity
    if category:
        filt["category"] = category
    if status_filter:
        filt["status"] = status_filter

    findings = await get_col(db, COLLECTION_FINDINGS, is_demo).find(filt).sort("_id", ASCENDING).to_list(length=500)
    return [FindingResponse(**serialize_doc(f)) for f in findings]
