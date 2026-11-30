from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.api.deps import get_current_user, require_production_user
from app.core.ssrf import SSRFValidationError, normalize_website_input
from app.database.mongodb import (
    COLLECTION_AI_CONVERSATIONS,
    COLLECTION_ALERTS,
    COLLECTION_FINDINGS,
    COLLECTION_REPORTS,
    COLLECTION_SCANS,
    COLLECTION_SCAN_SCHEDULES,
    COLLECTION_WEBSITES,
    get_col,
    get_database,
)
from app.database.objectid import parse_object_id, serialize_doc
from app.models.documents import WebsiteDocument
from app.schemas.website import (
    VerificationInstructions,
    WebsiteCreate,
    WebsiteResponse,
    WebsiteVerifyRequest,
    WebsiteVerifyResponse,
)
from app.services.verification import (
    build_verification_instructions,
    expected_well_known_url,
    generate_verification_token,
    verification_status_label,
    verify_domain_ownership,
)

router = APIRouter(prefix="/websites", tags=["Websites"])


async def _serialize_website(website: dict, db: AsyncDatabase, is_demo: bool = False) -> WebsiteResponse:
    latest_scan = await get_col(db, COLLECTION_SCANS, is_demo).find_one(
        {"website_id": website["_id"]},
        sort=[("started_at", DESCENDING), ("_id", DESCENDING)],
    )
    instr = VerificationInstructions(**build_verification_instructions(website["domain"], website["verification_token"]))
    base = serialize_doc(website)
    v_status = base.get("verification_status", "pending")
    default_v_url = (
        instr.http_well_known_url
        if base.get("verification_method") == "http_well_known"
        else f"TXT {instr.dns_txt_host}"
    )
    return WebsiteResponse(
        id=base["id"],
        domain=base["domain"],
        display_url=base.get("display_url", f"https://{base['domain']}"),
        verification_token=base["verification_token"],
        verification_method=base.get("verification_method", "dns_txt"),
        verification_status=v_status,
        verification_status_label=base.get("demo_status_label") or verification_status_label(v_status),
        verification_url=base.get("verification_url") or default_v_url,
        last_verification_attempt=base.get("last_verification_attempt"),
        verification_error=base.get("verification_error"),
        verified_at=base.get("verified_at"),
        created_at=base["created_at"],
        updated_at=base.get("updated_at"),
        latest_score=latest_scan.get("security_score") if latest_scan else base.get("security_score"),
        latest_grade=latest_scan.get("score_grade") if latest_scan else base.get("risk_level"),
        latest_scan_status=latest_scan.get("status") if latest_scan else None,
        last_scan_at=(latest_scan.get("completed_at") or latest_scan.get("started_at")) if latest_scan else base.get("last_scan_at"),
        is_demo=bool(is_demo or base.get("is_demo", False)),
        is_simulated=bool(is_demo or base.get("is_simulated", False)),
        demo_status_label=base.get("demo_status_label"),
        verification_instructions=instr,
    )


@router.post("", response_model=WebsiteResponse, status_code=status.HTTP_201_CREATED)
async def create_website(
    payload: WebsiteCreate,
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    try:
        domain, normalized_url = normalize_website_input(payload.url)
    except SSRFValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    existing = await db[COLLECTION_WEBSITES].find_one({"user_id": current_user["_id"], "domain": domain})
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Domain '{domain}' is already registered under your account.",
        )

    initial_v_url = (
        expected_well_known_url(domain, "https")
        if payload.verification_method == "http_well_known"
        else f"TXT _appshield-verification.{domain}"
    )

    doc = WebsiteDocument(
        user_id=current_user["_id"],
        domain=domain,
        display_url=normalized_url,
        verification_token=generate_verification_token(),
        verification_method=payload.verification_method,
        verification_status="pending",
        verification_url=initial_v_url,
    ).model_dump(by_alias=True)
    doc["environment"] = "production"
    doc["is_demo"] = False

    try:
        await db[COLLECTION_WEBSITES].insert_one(doc)
    except DuplicateKeyError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Domain '{domain}' is already registered under your account.",
        )

    return await _serialize_website(doc, db, is_demo=False)


@router.get("", response_model=List[WebsiteResponse])
async def list_websites(
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    websites = await get_col(db, COLLECTION_WEBSITES, is_demo).find(
        {"user_id": current_user["_id"]}
    ).sort("created_at", DESCENDING).to_list(length=500)
    return [await _serialize_website(w, db, is_demo=is_demo) for w in websites]


@router.get("/{website_id}", response_model=WebsiteResponse)
async def get_website(
    website_id: str,
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    oid = parse_object_id(website_id, "Website")
    website = await get_col(db, COLLECTION_WEBSITES, is_demo).find_one({"_id": oid, "user_id": current_user["_id"]})
    if not website:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website not found.")
    return await _serialize_website(website, db, is_demo=is_demo)


@router.delete("/{website_id}", status_code=status.HTTP_200_OK)
async def delete_website(
    website_id: str,
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    oid = parse_object_id(website_id, "Website")
    website = await db[COLLECTION_WEBSITES].find_one({"_id": oid, "user_id": current_user["_id"]})
    if not website:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website not found.")

    await db[COLLECTION_FINDINGS].delete_many({"website_id": oid, "user_id": current_user["_id"]})
    await db[COLLECTION_REPORTS].delete_many({"website_id": oid, "user_id": current_user["_id"]})
    await db[COLLECTION_ALERTS].delete_many({"website_id": oid, "user_id": current_user["_id"]})
    await db[COLLECTION_SCAN_SCHEDULES].delete_many({"website_id": oid, "user_id": current_user["_id"]})
    await db[COLLECTION_AI_CONVERSATIONS].delete_many({"website_id": oid, "user_id": current_user["_id"]})
    await db[COLLECTION_SCANS].delete_many({"website_id": oid, "user_id": current_user["_id"]})
    del_res = await db[COLLECTION_WEBSITES].delete_one({"_id": oid, "user_id": current_user["_id"]})
    if del_res.deleted_count != 1:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website could not be deleted or no longer exists.")

    return {"message": f"Deleted {website['domain']}.", "id": website_id, "deleted": True}


@router.post("/{website_id}/regenerate-token", response_model=WebsiteResponse)
async def regenerate_verification_token(
    website_id: str,
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    oid = parse_object_id(website_id, "Website")
    website = await db[COLLECTION_WEBSITES].find_one({"_id": oid, "user_id": current_user["_id"]})
    if not website:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website not found.")

    now = datetime.now(timezone.utc)
    new_token = generate_verification_token()
    await db[COLLECTION_WEBSITES].update_one(
        {"_id": oid, "user_id": current_user["_id"]},
        {
            "$set": {
                "verification_token": new_token,
                "verification_status": "pending",
                "verification_error": None,
                "verified_at": None,
                "last_verification_attempt": None,
                "updated_at": now,
            }
        },
    )
    updated = await db[COLLECTION_WEBSITES].find_one({"_id": oid})
    return await _serialize_website(updated, db, is_demo=False)


@router.post("/{website_id}/verify", response_model=WebsiteVerifyResponse)
async def verify_website(
    website_id: str,
    payload: WebsiteVerifyRequest = WebsiteVerifyRequest(),
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    oid = parse_object_id(website_id, "Website")
    website = await db[COLLECTION_WEBSITES].find_one({"_id": oid, "user_id": current_user["_id"]})
    if not website:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website not found.")

    method = payload.method or website.get("verification_method") or "dns_txt"
    outcome = verify_domain_ownership(website, method)
    now = datetime.now(timezone.utc)

    update_fields: dict = {
        "verification_method": method,
        "verification_url": outcome.checked_url,
        "last_verification_attempt": now,
        "updated_at": now,
    }
    if outcome.verified:
        update_fields["verification_status"] = "verified"
        update_fields["verified_at"] = now
        update_fields["verification_error"] = None
    else:
        if website.get("verification_status") != "verified":
            update_fields["verification_status"] = outcome.status
        update_fields["verification_error"] = outcome.message

    await db[COLLECTION_WEBSITES].update_one({"_id": oid}, {"$set": update_fields})
    updated = await db[COLLECTION_WEBSITES].find_one({"_id": oid})

    return WebsiteVerifyResponse(
        verified=outcome.verified,
        method=method,
        status=outcome.status,
        status_label=outcome.status_label,
        checked_url=outcome.checked_url,
        http_status=outcome.http_status,
        content_type=outcome.content_type,
        message=outcome.message,
        website=await _serialize_website(updated, db, is_demo=False),
    )
