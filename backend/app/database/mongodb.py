import logging
from typing import Optional

from fastapi import HTTPException, status
from pymongo import ASCENDING, DESCENDING, AsyncMongoClient, IndexModel
from pymongo.asynchronous.collection import AsyncCollection
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import PyMongoError

from app.core.config import get_settings

logger = logging.getLogger("appshield.mongodb")

COLLECTION_USERS = "users"
COLLECTION_WEBSITES = "websites"
COLLECTION_SCANS = "scans"
COLLECTION_FINDINGS = "findings"
COLLECTION_REPORTS = "reports"
COLLECTION_ALERTS = "alerts"
COLLECTION_SCAN_SCHEDULES = "scan_schedules"
COLLECTION_AI_CONVERSATIONS = "ai_conversations"

DEMO_COLLECTION_MAP = {
    COLLECTION_USERS: "demo_users",
    COLLECTION_WEBSITES: "demo_websites",
    COLLECTION_SCANS: "demo_scans",
    COLLECTION_FINDINGS: "demo_findings",
    COLLECTION_REPORTS: "demo_reports",
    COLLECTION_ALERTS: "demo_alerts",
    COLLECTION_SCAN_SCHEDULES: "demo_scan_schedules",
    COLLECTION_AI_CONVERSATIONS: "demo_ai_conversations",
}


def resolve_collection_name(base_name: str, is_demo: bool = False) -> str:
    if is_demo:
        return DEMO_COLLECTION_MAP[base_name]
    return base_name


def get_col(db: AsyncDatabase, base_name: str, is_demo: bool = False) -> AsyncCollection:
    return db[resolve_collection_name(base_name, is_demo=is_demo)]


class MongoManager:
    client: Optional[AsyncMongoClient] = None
    db: Optional[AsyncDatabase] = None


mongo_manager = MongoManager()


async def _ensure_collection_set_indexes(db: AsyncDatabase, is_demo: bool) -> None:
    await get_col(db, COLLECTION_USERS, is_demo).create_indexes(
        [
            IndexModel([("email", ASCENDING)], unique=True, name="idx_users_email_unique"),
        ]
    )

    await get_col(db, COLLECTION_WEBSITES, is_demo).create_indexes(
        [
            IndexModel([("user_id", ASCENDING)], name="idx_websites_user_id"),
            IndexModel([("domain", ASCENDING)], name="idx_websites_domain"),
            IndexModel(
                [("user_id", ASCENDING), ("domain", ASCENDING)],
                unique=True,
                name="idx_websites_user_domain_unique",
            ),
        ]
    )

    await get_col(db, COLLECTION_SCANS, is_demo).create_indexes(
        [
            IndexModel([("user_id", ASCENDING)], name="idx_scans_user_id"),
            IndexModel([("website_id", ASCENDING)], name="idx_scans_website_id"),
            IndexModel([("created_at", DESCENDING)], name="idx_scans_created_at"),
            IndexModel(
                [("website_id", ASCENDING), ("status", ASCENDING), ("completed_at", DESCENDING)],
                name="idx_scans_site_status_completed",
            ),
            IndexModel(
                [("user_id", ASCENDING), ("started_at", DESCENDING)],
                name="idx_scans_user_started",
            ),
        ]
    )

    await get_col(db, COLLECTION_FINDINGS, is_demo).create_indexes(
        [
            IndexModel([("scan_id", ASCENDING)], name="idx_findings_scan_id"),
            IndexModel([("user_id", ASCENDING)], name="idx_findings_user_id"),
            IndexModel([("severity", ASCENDING)], name="idx_findings_severity"),
            IndexModel(
                [("scan_id", ASCENDING), ("severity", ASCENDING), ("status", ASCENDING)],
                name="idx_findings_scan_sev_status",
            ),
        ]
    )

    await get_col(db, COLLECTION_REPORTS, is_demo).create_indexes(
        [
            IndexModel([("scan_id", ASCENDING)], name="idx_reports_scan_id"),
            IndexModel([("user_id", ASCENDING), ("created_at", DESCENDING)], name="idx_reports_user_created"),
        ]
    )

    await get_col(db, COLLECTION_ALERTS, is_demo).create_indexes(
        [
            IndexModel([("user_id", ASCENDING)], name="idx_alerts_user_id"),
            IndexModel([("is_read", ASCENDING)], name="idx_alerts_is_read"),
            IndexModel(
                [("user_id", ASCENDING), ("is_read", ASCENDING), ("created_at", DESCENDING)],
                name="idx_alerts_user_read_created",
            ),
        ]
    )

    await get_col(db, COLLECTION_SCAN_SCHEDULES, is_demo).create_indexes(
        [
            IndexModel([("next_scan_at", ASCENDING)], name="idx_schedules_next_scan_at"),
            IndexModel([("website_id", ASCENDING)], unique=True, name="idx_schedules_website_unique"),
            IndexModel([("user_id", ASCENDING)], name="idx_schedules_user_id"),
        ]
    )

    await get_col(db, COLLECTION_AI_CONVERSATIONS, is_demo).create_indexes(
        [
            IndexModel([("user_id", ASCENDING)], name="idx_ai_user_id"),
            IndexModel([("user_id", ASCENDING), ("created_at", DESCENDING)], name="idx_ai_user_created"),
        ]
    )


async def ensure_indexes(db: AsyncDatabase) -> None:
    """Safely and idempotently create indexes for both production and demo collections."""
    await _ensure_collection_set_indexes(db, is_demo=False)
    await _ensure_collection_set_indexes(db, is_demo=True)


async def connect_to_mongo() -> AsyncDatabase:
    """Create the shared AsyncMongoClient, verify connectivity via ping, and ensure indexes."""
    settings = get_settings()
    if mongo_manager.client is None:
        mongo_manager.client = AsyncMongoClient(
            settings.MONGODB_URI,
            serverSelectionTimeoutMS=settings.MONGODB_CONNECT_TIMEOUT_MS,
            connectTimeoutMS=settings.MONGODB_CONNECT_TIMEOUT_MS,
        )
        mongo_manager.db = mongo_manager.client[settings.MONGODB_DATABASE]

    try:
        await mongo_manager.client.admin.command("ping")
        await ensure_indexes(mongo_manager.db)
        logger.info(
            "Connected to MongoDB (%s / db=%s)",
            settings.redacted_mongodb_uri,
            settings.MONGODB_DATABASE,
        )
    except PyMongoError as exc:
        logger.error(
            "MongoDB connection check failed (%s / db=%s): %s",
            settings.redacted_mongodb_uri,
            settings.MONGODB_DATABASE,
            type(exc).__name__,
        )
    return mongo_manager.db


async def close_mongo_connection() -> None:
    if mongo_manager.client is not None:
        await mongo_manager.client.close()
        mongo_manager.client = None
        mongo_manager.db = None
        logger.info("MongoDB client closed.")


async def ping_mongo() -> bool:
    if mongo_manager.client is None:
        return False
    try:
        await mongo_manager.client.admin.command("ping")
        return True
    except PyMongoError:
        return False


def get_database() -> AsyncDatabase:
    if mongo_manager.db is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection is not initialized.",
        )
    return mongo_manager.db
