from email.message import EmailMessage
import logging
import smtplib
from typing import Any, Dict, Optional

from bson import ObjectId
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import get_settings
from app.database.mongodb import COLLECTION_ALERTS
from app.models.documents import AlertDocument

logger = logging.getLogger("appshield.alerts")


def _send_smtp_email(to_email: str, subject: str, body: str) -> None:
    settings = get_settings()
    if not settings.SMTP_ENABLED or not settings.SMTP_HOST:
        return

    msg = EmailMessage()
    msg["Subject"] = f"[AppShield AI] {subject}"
    msg["From"] = settings.SMTP_FROM_EMAIL
    msg["To"] = to_email
    msg.set_content(body)

    try:
        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as server:
            if settings.SMTP_USE_TLS:
                server.starttls()
            if settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
                server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            server.send_message(msg)
    except Exception as exc:
        logger.warning("Failed to send SMTP alert email: %s", type(exc).__name__)


async def create_alert(
    db: AsyncDatabase,
    user: Dict[str, Any],
    website_id: ObjectId,
    alert_type: str,
    severity: str,
    title: str,
    message: str,
    scan_id: Optional[ObjectId] = None,
) -> Optional[Dict[str, Any]]:
    """Create an in-app MongoDB alert respecting user preferences and optional SMTP email."""
    prefs = user.get("notification_preferences") or {}
    pref_map = {
        "ssl_expiring": "alert_on_ssl_expiry",
        "ssl_expired": "alert_on_ssl_expiry",
        "score_drop": "alert_on_score_drop",
        "critical_finding": "alert_on_critical_finding",
        "config_change": "alert_on_config_change",
        "scan_failed": "alert_on_schedule_failure",
    }
    pref_key = pref_map.get(alert_type)
    if pref_key and prefs.get(pref_key) is False:
        return None

    doc = AlertDocument(
        user_id=user["_id"],
        website_id=website_id,
        scan_id=scan_id,
        type=alert_type,
        severity=severity,
        title=title,
        message=message,
        is_read=False,
    ).model_dump(by_alias=True)

    await db[COLLECTION_ALERTS].insert_one(doc)

    if prefs.get("email_enabled") and user.get("email"):
        _send_smtp_email(user["email"], title, message)

    return doc
