from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase

from app.api.deps import get_current_user, require_production_user
from app.database.mongodb import COLLECTION_SCAN_SCHEDULES, COLLECTION_WEBSITES, get_col, get_database
from app.database.objectid import parse_object_id
from app.models.documents import ScanScheduleDocument
from app.schemas.dashboard import ScheduleCreate, ScheduleResponse, ScheduleUpdate
from app.services.scheduler_service import compute_next_scan_at

router = APIRouter(prefix="/schedules", tags=["Scan Schedules"])


def _to_schedule_resp(sched: dict, domain: str) -> ScheduleResponse:
    return ScheduleResponse(
        id=str(sched["_id"]),
        website_id=str(sched["website_id"]),
        website_domain=domain,
        frequency=sched["frequency"],
        enabled=sched["enabled"],
        next_scan_at=sched.get("next_scan_at"),
        last_run_at=sched.get("last_run_at"),
        created_at=sched["created_at"],
        updated_at=sched.get("updated_at"),
    )


@router.get("", response_model=List[ScheduleResponse])
async def list_schedules(
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    schedules = await get_col(db, COLLECTION_SCAN_SCHEDULES, is_demo).find(
        {"user_id": current_user["_id"]}
    ).sort("created_at", DESCENDING).to_list(length=200)
    site_ids = list({s["website_id"] for s in schedules})
    sites = await get_col(db, COLLECTION_WEBSITES, is_demo).find({"_id": {"$in": site_ids}}).to_list(length=len(site_ids) or 1)
    domain_map = {s["_id"]: s["domain"] for s in sites}
    return [_to_schedule_resp(s, domain_map.get(s["website_id"], "")) for s in schedules]


@router.post("", response_model=ScheduleResponse, status_code=status.HTTP_201_CREATED)
async def create_or_upsert_schedule(
    payload: ScheduleCreate,
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    site_oid = parse_object_id(payload.website_id, "Website")
    website = await db[COLLECTION_WEBSITES].find_one({"_id": site_oid, "user_id": current_user["_id"]})
    if not website:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website not found.")
    if website.get("verification_status") != "verified":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verify domain ownership before configuring automated monitoring.",
        )

    existing = await db[COLLECTION_SCAN_SCHEDULES].find_one(
        {"website_id": site_oid, "user_id": current_user["_id"]}
    )
    next_at = compute_next_scan_at(payload.frequency) if payload.enabled else None
    now = datetime.now(timezone.utc)

    if existing:
        await db[COLLECTION_SCAN_SCHEDULES].update_one(
            {"_id": existing["_id"]},
            {
                "$set": {
                    "frequency": payload.frequency,
                    "enabled": payload.enabled,
                    "next_scan_at": next_at,
                    "updated_at": now,
                }
            },
        )
        updated = await db[COLLECTION_SCAN_SCHEDULES].find_one({"_id": existing["_id"]})
        return _to_schedule_resp(updated, website["domain"])

    sched_doc = ScanScheduleDocument(
        user_id=current_user["_id"],
        website_id=site_oid,
        frequency=payload.frequency,
        enabled=payload.enabled,
        next_scan_at=next_at,
    ).model_dump(by_alias=True)
    sched_doc["environment"] = "production"
    sched_doc["is_demo"] = False
    await db[COLLECTION_SCAN_SCHEDULES].insert_one(sched_doc)
    return _to_schedule_resp(sched_doc, website["domain"])


@router.patch("/{schedule_id}", response_model=ScheduleResponse)
async def update_schedule(
    schedule_id: str,
    payload: ScheduleUpdate,
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    sched_oid = parse_object_id(schedule_id, "Schedule")
    sched = await db[COLLECTION_SCAN_SCHEDULES].find_one({"_id": sched_oid, "user_id": current_user["_id"]})
    if not sched:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found.")

    frequency = payload.frequency if payload.frequency is not None else sched["frequency"]
    enabled = payload.enabled if payload.enabled is not None else sched["enabled"]
    next_at = compute_next_scan_at(frequency) if enabled else None

    await db[COLLECTION_SCAN_SCHEDULES].update_one(
        {"_id": sched_oid},
        {
            "$set": {
                "frequency": frequency,
                "enabled": enabled,
                "next_scan_at": next_at,
                "updated_at": datetime.now(timezone.utc),
            }
        },
    )
    updated = await db[COLLECTION_SCAN_SCHEDULES].find_one({"_id": sched_oid})
    website = await db[COLLECTION_WEBSITES].find_one({"_id": updated["website_id"]})
    return _to_schedule_resp(updated, website["domain"] if website else "")


@router.delete("/{schedule_id}")
async def delete_schedule(
    schedule_id: str,
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    sched_oid = parse_object_id(schedule_id, "Schedule")
    sched = await db[COLLECTION_SCAN_SCHEDULES].find_one({"_id": sched_oid, "user_id": current_user["_id"]})
    if not sched:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found.")
    await db[COLLECTION_SCAN_SCHEDULES].delete_one({"_id": sched_oid})
    return {"message": "Schedule deleted.", "id": schedule_id}
