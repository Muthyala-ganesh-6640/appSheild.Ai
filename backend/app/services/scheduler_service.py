import asyncio
from datetime import datetime, timedelta, timezone
import logging

from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import get_settings
from app.database.mongodb import (
    COLLECTION_SCANS,
    COLLECTION_SCAN_SCHEDULES,
    COLLECTION_WEBSITES,
    mongo_manager,
)
from app.models.documents import ScanDocument
from app.services.scan_service import run_scan_job

logger = logging.getLogger("appshield.scheduler")

FREQUENCY_DELTAS = {
    "daily": timedelta(days=1),
    "weekly": timedelta(weeks=1),
    "monthly": timedelta(days=30),
}


def compute_next_scan_at(frequency: str, from_time: datetime | None = None) -> datetime | None:
    if frequency == "manual":
        return None
    base = from_time or datetime.now(timezone.utc)
    delta = FREQUENCY_DELTAS.get(frequency)
    return base + delta if delta else None


async def process_due_schedules(db: AsyncDatabase) -> int:
    """Find due enabled schedules for verified websites and execute scans in MongoDB."""
    now = datetime.now(timezone.utc)
    due_schedules = await db[COLLECTION_SCAN_SCHEDULES].find(
        {
            "enabled": True,
            "frequency": {"$ne": "manual"},
            "next_scan_at": {"$ne": None, "$lte": now},
        }
    ).to_list(length=100)

    executed = 0
    for sched in due_schedules:
        website = await db[COLLECTION_WEBSITES].find_one({"_id": sched["website_id"]})
        if not website or website.get("verification_status") != "verified":
            await db[COLLECTION_SCAN_SCHEDULES].update_one(
                {"_id": sched["_id"]},
                {
                    "$set": {
                        "next_scan_at": compute_next_scan_at(sched["frequency"], now),
                        "updated_at": now,
                    }
                },
            )
            continue

        active = await db[COLLECTION_SCANS].find_one(
            {
                "website_id": website["_id"],
                "status": {"$in": ["queued", "running"]},
            }
        )
        if active:
            continue

        scan_doc = ScanDocument(
            website_id=website["_id"],
            user_id=sched["user_id"],
            status="queued",
        ).model_dump(by_alias=True)
        await db[COLLECTION_SCANS].insert_one(scan_doc)

        await db[COLLECTION_SCAN_SCHEDULES].update_one(
            {"_id": sched["_id"]},
            {
                "$set": {
                    "last_run_at": now,
                    "next_scan_at": compute_next_scan_at(sched["frequency"], now),
                    "updated_at": now,
                }
            },
        )

        await run_scan_job(db, scan_doc["_id"], is_scheduled=True)
        executed += 1

    return executed


async def scheduler_loop(stop_event: asyncio.Event) -> None:
    settings = get_settings()
    if not settings.SCHEDULER_ENABLED:
        return
    poll_seconds = max(15, settings.SCHEDULER_POLL_SECONDS)
    logger.info("Background MongoDB scan scheduler started (poll interval %ss)", poll_seconds)
    while not stop_event.is_set():
        try:
            if mongo_manager.db is not None:
                await process_due_schedules(mongo_manager.db)
        except Exception as exc:
            logger.warning("Scheduler tick error: %s", type(exc).__name__)

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=poll_seconds)
        except asyncio.TimeoutError:
            continue
