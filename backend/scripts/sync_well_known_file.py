"""
Sync a domain's current MongoDB verification token into frontend/public/.well-known/appshield-verification.txt.
Reads MONGODB_URI and MONGODB_DATABASE from application settings without hardcoding tokens or printing secrets.

Usage:
    python -m scripts.sync_well_known_file --domain app.bytexl.ai
"""
import argparse
from pathlib import Path
from typing import Optional

from pymongo import MongoClient

from app.core.config import get_settings
from app.database.mongodb import COLLECTION_USERS, COLLECTION_WEBSITES


DEFAULT_OUTPUT = Path(__file__).resolve().parents[2] / "frontend" / "public" / ".well-known" / "appshield-verification.txt"


def fetch_current_token_from_mongo(domain: str, user_email: Optional[str] = None) -> dict:
    """Return non-sensitive metadata and current verification_token from MongoDB for the requested domain."""
    settings = get_settings()
    clean_domain = domain.strip().lower()
    client = MongoClient(settings.MONGODB_URI, serverSelectionTimeoutMS=5000)
    try:
        db = client[settings.MONGODB_DATABASE]
        query: dict = {"domain": clean_domain}
        if user_email:
            user = db[COLLECTION_USERS].find_one({"email": user_email.strip().lower()})
            if not user:
                raise LookupError(f"No user found matching email filter for domain '{clean_domain}'.")
            query["user_id"] = user["_id"]

        cursor = db[COLLECTION_WEBSITES].find(query).sort([("updated_at", -1), ("created_at", -1)]).limit(1)
        docs = list(cursor)
        if not docs:
            raise LookupError(f"No MongoDB website verification record found for domain '{clean_domain}'.")

        doc = docs[0]
        token = str(doc.get("verification_token") or "").strip()
        if not token:
            raise ValueError(f"Website record {doc['_id']} for '{clean_domain}' has an empty verification_token.")

        return {
            "website_id": str(doc["_id"]),
            "domain": clean_domain,
            "verification_status": str(doc.get("verification_status") or "pending"),
            "token": token,
        }
    finally:
        client.close()


def write_well_known_token_file(token: str, output_path: Path = DEFAULT_OUTPUT) -> Path:
    """Write only the exact verification token (UTF-8, no extra whitespace or newline) to the target .well-known file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(token.strip(), encoding="utf-8", newline="\n")
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Export current AppShield AI MongoDB verification token to frontend/public/.well-known.")
    parser.add_argument("--domain", required=True, help="Target registered domain, e.g. app.bytexl.ai")
    parser.add_argument("--user-email", default=None, help="Optional owner account email if multiple users registered the domain")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Output file path")
    args = parser.parse_args()

    record = fetch_current_token_from_mongo(args.domain, user_email=args.user_email)
    written_path = write_well_known_token_file(record["token"], output_path=args.output)
    masked = f"{record['token'][:16]}...({len(record['token'])} chars)"
    print(
        f"Synced .well-known verification file for domain={record['domain']} "
        f"(website_id={record['website_id']}, status={record['verification_status']}, token={masked}) -> {written_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
