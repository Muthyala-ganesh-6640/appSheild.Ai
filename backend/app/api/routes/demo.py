from fastapi import APIRouter, Depends, HTTPException, status
from pymongo.asynchronous.database import AsyncDatabase

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.database.mongodb import (
    COLLECTION_ALERTS,
    COLLECTION_FINDINGS,
    COLLECTION_REPORTS,
    COLLECTION_SCANS,
    COLLECTION_WEBSITES,
    get_col,
    get_database,
)
from app.services.demo_service import seed_demo_environment

router = APIRouter(prefix="/demo", tags=["Demo Mode"])


@router.get("/info")
async def demo_info():
    settings = get_settings()
    return {
        "demo_enabled": settings.DEMO_ENABLED,
        "demo_email": settings.DEMO_USER_EMAIL if settings.DEMO_ENABLED else None,
        "read_only": True,
    }


@router.post("/reset")
async def reset_demo(
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    """
    Restore all isolated demo_* collections to their initial sample state.
    Requires an active Demo Mode session and never touches production collections.
    """
    if not current_user.get("is_demo"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo reset can only be triggered from an active Demo Mode session.",
        )

    await seed_demo_environment(db, reset=True)
    return {
        "message": "Demo environment reset to original sample data.",
        "environment": "demo",
        "counts": {
            "websites": await get_col(db, COLLECTION_WEBSITES, is_demo=True).count_documents({}),
            "scans": await get_col(db, COLLECTION_SCANS, is_demo=True).count_documents({}),
            "findings": await get_col(db, COLLECTION_FINDINGS, is_demo=True).count_documents({}),
            "reports": await get_col(db, COLLECTION_REPORTS, is_demo=True).count_documents({}),
            "alerts": await get_col(db, COLLECTION_ALERTS, is_demo=True).count_documents({}),
        },
    }
