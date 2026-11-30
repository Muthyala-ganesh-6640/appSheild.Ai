from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase

from app.api.deps import get_current_user
from app.database.mongodb import COLLECTION_ALERTS, COLLECTION_WEBSITES, get_col, get_database
from app.database.objectid import parse_object_id
from app.schemas.dashboard import AlertResponse

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("", response_model=List[AlertResponse])
async def list_alerts(
    unread_only: bool = Query(default=False),
    website_id: Optional[str] = Query(default=None),
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    filt: dict = {"user_id": current_user["_id"]}
    if unread_only:
        filt["is_read"] = False
    if website_id is not None:
        filt["website_id"] = parse_object_id(website_id, "Website")

    alerts = (
        await get_col(db, COLLECTION_ALERTS, is_demo)
        .find(filt)
        .sort([("created_at", DESCENDING), ("_id", DESCENDING)])
        .to_list(length=200)
    )
    site_ids = list({a["website_id"] for a in alerts})
    sites = await get_col(db, COLLECTION_WEBSITES, is_demo).find({"_id": {"$in": site_ids}}).to_list(length=len(site_ids) or 1)
    domain_map = {s["_id"]: s["domain"] for s in sites}

    return [
        AlertResponse(
            id=str(a["_id"]),
            website_id=str(a["website_id"]),
            website_domain=domain_map.get(a["website_id"]),
            scan_id=str(a["scan_id"]) if a.get("scan_id") else None,
            type=a["type"],
            severity=a["severity"],
            title=a.get("title", a["type"]),
            message=a["message"],
            is_read=a["is_read"],
            created_at=a["created_at"],
        )
        for a in alerts
    ]


@router.patch("/read-all")
async def mark_all_alerts_read(
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    result = await get_col(db, COLLECTION_ALERTS, is_demo).update_many(
        {"user_id": current_user["_id"], "is_read": False},
        {"$set": {"is_read": True}},
    )
    return {"marked_read": result.modified_count}


@router.patch("/{alert_id}/read", response_model=AlertResponse)
async def mark_alert_read(
    alert_id: str,
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    alert_oid = parse_object_id(alert_id, "Alert")
    alerts_col = get_col(db, COLLECTION_ALERTS, is_demo)
    alert = await alerts_col.find_one({"_id": alert_oid, "user_id": current_user["_id"]})
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")

    await alerts_col.update_one({"_id": alert_oid}, {"$set": {"is_read": True}})
    alert["is_read"] = True
    website = await get_col(db, COLLECTION_WEBSITES, is_demo).find_one({"_id": alert["website_id"]})
    return AlertResponse(
        id=str(alert["_id"]),
        website_id=str(alert["website_id"]),
        website_domain=website["domain"] if website else None,
        scan_id=str(alert["scan_id"]) if alert.get("scan_id") else None,
        type=alert["type"],
        severity=alert["severity"],
        title=alert.get("title", alert["type"]),
        message=alert["message"],
        is_read=alert["is_read"],
        created_at=alert["created_at"],
    )
