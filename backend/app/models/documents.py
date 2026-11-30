from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from bson import ObjectId
from pydantic import BaseModel, ConfigDict, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def default_notification_prefs() -> Dict[str, Any]:
    return {
        "in_app_enabled": True,
        "email_enabled": False,
        "alert_on_ssl_expiry": True,
        "alert_on_score_drop": True,
        "alert_on_critical_finding": True,
        "alert_on_config_change": True,
        "alert_on_schedule_failure": True,
    }


class MongoDocBase(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)


class UserDocument(MongoDocBase):
    id: ObjectId = Field(default_factory=ObjectId, alias="_id")
    name: str
    email: str
    password_hash: str
    notification_preferences: Dict[str, Any] = Field(default_factory=default_notification_prefs)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    is_active: bool = True


class WebsiteDocument(MongoDocBase):
    id: ObjectId = Field(default_factory=ObjectId, alias="_id")
    user_id: ObjectId
    domain: str
    display_url: str
    verification_token: str
    verification_method: str = "dns_txt"
    verification_status: str = "pending"
    verification_url: Optional[str] = None
    last_verification_attempt: Optional[datetime] = None
    verification_error: Optional[str] = None
    verified_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    last_scan_at: Optional[datetime] = None
    security_score: Optional[float] = None


class ScanDocument(MongoDocBase):
    id: ObjectId = Field(default_factory=ObjectId, alias="_id")
    website_id: ObjectId
    user_id: ObjectId
    status: str = "queued"
    security_score: Optional[float] = None
    score_grade: Optional[str] = None
    coverage_percentage: Optional[float] = None
    category_scores: Optional[Dict[str, Any]] = None
    ssl_results: Optional[Dict[str, Any]] = None
    header_results: Optional[List[Dict[str, Any]]] = None
    cookie_results: Optional[List[Dict[str, Any]]] = None
    dns_results: Optional[Dict[str, Any]] = None
    summary_data: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    started_at: datetime = Field(default_factory=utcnow)
    completed_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utcnow)


class FindingDocument(MongoDocBase):
    id: ObjectId = Field(default_factory=ObjectId, alias="_id")
    scan_id: ObjectId
    website_id: ObjectId
    user_id: ObjectId
    category: str
    check_key: str
    title: str
    description: str
    severity: str
    evidence: Optional[Dict[str, Any]] = None
    recommendation: Optional[str] = None
    status: str
    created_at: datetime = Field(default_factory=utcnow)


class ReportDocument(MongoDocBase):
    id: ObjectId = Field(default_factory=ObjectId, alias="_id")
    scan_id: ObjectId
    website_id: ObjectId
    user_id: ObjectId
    report_path: str
    json_path: Optional[str] = None
    report_format: str = "pdf"
    ai_summary: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)


class AlertDocument(MongoDocBase):
    id: ObjectId = Field(default_factory=ObjectId, alias="_id")
    user_id: ObjectId
    website_id: ObjectId
    scan_id: Optional[ObjectId] = None
    type: str
    severity: str
    title: str
    message: str
    is_read: bool = False
    created_at: datetime = Field(default_factory=utcnow)


class ScanScheduleDocument(MongoDocBase):
    id: ObjectId = Field(default_factory=ObjectId, alias="_id")
    user_id: ObjectId
    website_id: ObjectId
    frequency: str = "weekly"
    enabled: bool = True
    next_scan_at: Optional[datetime] = None
    last_run_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class AIConversationDocument(MongoDocBase):
    id: ObjectId = Field(default_factory=ObjectId, alias="_id")
    user_id: ObjectId
    website_id: Optional[ObjectId] = None
    scan_id: Optional[ObjectId] = None
    question: str
    answer: str
    provider_used: str = "ollama"
    created_at: datetime = Field(default_factory=utcnow)
