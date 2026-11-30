"""
Optional non-destructive migration utility: copies records from a legacy SQLite
AppShield AI database (appshield.db) into MongoDB while preserving relationships
through explicit ID mapping. Never modifies or deletes the source SQLite file.

Usage:
    python scripts/migrate_sql_to_mongo.py --sqlite-path ./appshield.db
"""
import argparse
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, Optional

from bson import ObjectId
from pymongo import AsyncMongoClient

from app.core.config import get_settings
from app.database.mongodb import (
    COLLECTION_AI_CONVERSATIONS,
    COLLECTION_ALERTS,
    COLLECTION_FINDINGS,
    COLLECTION_REPORTS,
    COLLECTION_SCANS,
    COLLECTION_SCAN_SCHEDULES,
    COLLECTION_USERS,
    COLLECTION_WEBSITES,
    ensure_indexes,
)


def _parse_dt(val: Any) -> Optional[datetime]:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val
    dt = datetime.fromisoformat(str(val))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _parse_json(val: Any, default: Any = None) -> Any:
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    try:
        return json.loads(val)
    except Exception:
        return default


async def migrate_sqlite_to_mongo(sqlite_path: Path) -> Dict[str, int]:
    if not sqlite_path.exists():
        raise FileNotFoundError(f"Source SQLite database not found: {sqlite_path}")

    settings = get_settings()
    con = sqlite3.connect(str(sqlite_path))
    con.row_factory = sqlite3.Row

    client = AsyncMongoClient(settings.MONGODB_URI, serverSelectionTimeoutMS=5000)
    db = client[settings.MONGODB_DATABASE]
    await client.admin.command("ping")
    await ensure_indexes(db)

    user_map: Dict[int, ObjectId] = {}
    site_map: Dict[int, ObjectId] = {}
    scan_map: Dict[int, ObjectId] = {}
    counts: Dict[str, int] = {}

    try:
        # 1. Users
        rows = con.execute("SELECT * FROM users").fetchall()
        inserted = 0
        for r in rows:
            existing = await db[COLLECTION_USERS].find_one({"email": r["email"].lower()})
            if existing:
                user_map[r["id"]] = existing["_id"]
                continue
            oid = ObjectId()
            doc = {
                "_id": oid,
                "name": r["name"],
                "email": r["email"].lower(),
                "password_hash": r["password_hash"],
                "notification_preferences": _parse_json(r["notification_preferences"], {}),
                "created_at": _parse_dt(r["created_at"]) or datetime.now(timezone.utc),
                "updated_at": datetime.now(timezone.utc),
                "is_active": True,
                "legacy_sql_id": r["id"],
            }
            await db[COLLECTION_USERS].insert_one(doc)
            user_map[r["id"]] = oid
            inserted += 1
        counts["users"] = inserted

        # 2. Websites
        rows = con.execute("SELECT * FROM websites").fetchall()
        inserted = 0
        for r in rows:
            uid = user_map.get(r["user_id"])
            if not uid:
                continue
            existing = await db[COLLECTION_WEBSITES].find_one({"user_id": uid, "domain": r["domain"]})
            if existing:
                site_map[r["id"]] = existing["_id"]
                continue
            oid = ObjectId()
            doc = {
                "_id": oid,
                "user_id": uid,
                "domain": r["domain"],
                "display_url": r["display_url"],
                "verification_token": r["verification_token"],
                "verification_method": r["verification_method"],
                "verification_status": r["verification_status"],
                "verified_at": _parse_dt(r["verified_at"]),
                "created_at": _parse_dt(r["created_at"]) or datetime.now(timezone.utc),
                "updated_at": datetime.now(timezone.utc),
                "last_scan_at": None,
                "security_score": None,
                "legacy_sql_id": r["id"],
            }
            await db[COLLECTION_WEBSITES].insert_one(doc)
            site_map[r["id"]] = oid
            inserted += 1
        counts["websites"] = inserted

        # 3. Scans
        rows = con.execute("SELECT * FROM scans").fetchall()
        inserted = 0
        for r in rows:
            uid = user_map.get(r["user_id"])
            wid = site_map.get(r["website_id"])
            if not uid or not wid:
                continue
            oid = ObjectId()
            summary = _parse_json(r["summary_data"], {}) or {}
            doc = {
                "_id": oid,
                "website_id": wid,
                "user_id": uid,
                "status": r["status"],
                "security_score": r["security_score"],
                "score_grade": r["score_grade"],
                "coverage_percentage": r["coverage_percentage"],
                "category_scores": _parse_json(r["category_scores"]),
                "ssl_results": summary.get("ssl"),
                "header_results": summary.get("headers"),
                "cookie_results": summary.get("cookies"),
                "dns_results": summary.get("dns"),
                "summary_data": summary,
                "error_message": r["error_message"],
                "started_at": _parse_dt(r["started_at"]) or datetime.now(timezone.utc),
                "completed_at": _parse_dt(r["completed_at"]),
                "created_at": _parse_dt(r["started_at"]) or datetime.now(timezone.utc),
                "legacy_sql_id": r["id"],
            }
            await db[COLLECTION_SCANS].insert_one(doc)
            scan_map[r["id"]] = oid
            inserted += 1
        counts["scans"] = inserted

        # 4. Findings
        rows = con.execute("SELECT * FROM findings").fetchall()
        inserted = 0
        for r in rows:
            sid = scan_map.get(r["scan_id"])
            if not sid:
                continue
            scan_doc = await db[COLLECTION_SCANS].find_one({"_id": sid})
            doc = {
                "_id": ObjectId(),
                "scan_id": sid,
                "website_id": scan_doc["website_id"],
                "user_id": scan_doc["user_id"],
                "category": r["category"],
                "check_key": r["check_key"],
                "title": r["title"],
                "description": r["description"],
                "severity": r["severity"],
                "status": r["status"],
                "evidence": _parse_json(r["evidence"]),
                "recommendation": r["recommendation"],
                "created_at": _parse_dt(r["created_at"]) or datetime.now(timezone.utc),
            }
            await db[COLLECTION_FINDINGS].insert_one(doc)
            inserted += 1
        counts["findings"] = inserted

        # 5. Reports
        rows = con.execute("SELECT * FROM reports").fetchall()
        inserted = 0
        for r in rows:
            sid = scan_map.get(r["scan_id"])
            uid = user_map.get(r["user_id"])
            if not sid or not uid:
                continue
            scan_doc = await db[COLLECTION_SCANS].find_one({"_id": sid})
            doc = {
                "_id": ObjectId(),
                "scan_id": sid,
                "website_id": scan_doc["website_id"],
                "user_id": uid,
                "report_path": r["report_path"],
                "json_path": r["json_path"],
                "report_format": "pdf",
                "ai_summary": r["ai_summary"],
                "created_at": _parse_dt(r["created_at"]) or datetime.now(timezone.utc),
            }
            await db[COLLECTION_REPORTS].insert_one(doc)
            inserted += 1
        counts["reports"] = inserted

        # 6. Alerts
        rows = con.execute("SELECT * FROM alerts").fetchall()
        inserted = 0
        for r in rows:
            uid = user_map.get(r["user_id"])
            wid = site_map.get(r["website_id"])
            if not uid or not wid:
                continue
            doc = {
                "_id": ObjectId(),
                "user_id": uid,
                "website_id": wid,
                "scan_id": scan_map.get(r["scan_id"]) if r["scan_id"] else None,
                "type": r["type"],
                "severity": r["severity"],
                "title": r["title"],
                "message": r["message"],
                "is_read": bool(r["is_read"]),
                "created_at": _parse_dt(r["created_at"]) or datetime.now(timezone.utc),
            }
            await db[COLLECTION_ALERTS].insert_one(doc)
            inserted += 1
        counts["alerts"] = inserted

        # 7. Scan Schedules
        rows = con.execute("SELECT * FROM scan_schedules").fetchall()
        inserted = 0
        for r in rows:
            uid = user_map.get(r["user_id"])
            wid = site_map.get(r["website_id"])
            if not uid or not wid:
                continue
            existing = await db[COLLECTION_SCAN_SCHEDULES].find_one({"website_id": wid})
            if existing:
                continue
            doc = {
                "_id": ObjectId(),
                "user_id": uid,
                "website_id": wid,
                "frequency": r["frequency"],
                "enabled": bool(r["enabled"]),
                "next_scan_at": _parse_dt(r["next_scan_at"]),
                "last_run_at": _parse_dt(r["last_run_at"]),
                "created_at": _parse_dt(r["created_at"]) or datetime.now(timezone.utc),
                "updated_at": datetime.now(timezone.utc),
            }
            await db[COLLECTION_SCAN_SCHEDULES].insert_one(doc)
            inserted += 1
        counts["scan_schedules"] = inserted

        # 8. AI Conversations
        rows = con.execute("SELECT * FROM ai_conversations").fetchall()
        inserted = 0
        for r in rows:
            uid = user_map.get(r["user_id"])
            if not uid:
                continue
            doc = {
                "_id": ObjectId(),
                "user_id": uid,
                "website_id": site_map.get(r["website_id"]) if r["website_id"] else None,
                "scan_id": scan_map.get(r["scan_id"]) if r["scan_id"] else None,
                "question": r["question"],
                "answer": r["answer"],
                "provider_used": r["provider_used"],
                "created_at": _parse_dt(r["created_at"]) or datetime.now(timezone.utc),
            }
            await db[COLLECTION_AI_CONVERSATIONS].insert_one(doc)
            inserted += 1
        counts["ai_conversations"] = inserted

        return counts
    finally:
        con.close()
        await client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Migrate AppShield AI SQLite records into MongoDB.")
    parser.add_argument("--sqlite-path", default="./appshield.db", help="Path to source SQLite DB")
    args = parser.parse_args()
    summary = asyncio.run(migrate_sqlite_to_mongo(Path(args.sqlite_path)))
    print("Migration completed (source SQLite preserved):", summary)
