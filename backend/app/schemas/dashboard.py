from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class TrendPoint(BaseModel):
    date: str
    average_score: Optional[float] = None
    scan_count: int


class SeverityCount(BaseModel):
    severity: str
    count: int


class StatusCount(BaseModel):
    status: str
    count: int


class WebsiteComparisonItem(BaseModel):
    website_id: str
    domain: str
    verification_status: str
    latest_score: Optional[float] = None
    coverage_percentage: Optional[float] = None
    critical_issues: int = 0
    last_scan_at: Optional[datetime] = None


class DashboardSummaryResponse(BaseModel):
    total_websites: int
    verified_websites: int
    total_scans: int
    average_security_score: Optional[float] = None
    critical_issues: int
    high_issues: int = 0
    medium_issues: int = 0
    open_alerts: int
    is_demo: bool = False
    recent_scans: List[Dict[str, Any]]
    recent_alerts: List[Dict[str, Any]]
    website_overview: List[WebsiteComparisonItem]
    recommendations: List[str]
    active_scans: int


class DashboardTrendsResponse(BaseModel):
    score_trend: List[TrendPoint]
    vulnerabilities_by_severity: List[SeverityCount]
    check_distribution: List[StatusCount]
    website_comparison: List[WebsiteComparisonItem]
    scan_activity: List[TrendPoint]


class AIAskRequest(BaseModel):
    website_id: Optional[str] = None
    scan_id: Optional[str] = None
    question: str = Field(min_length=2, max_length=2000)


class AIGenerateReportRequest(BaseModel):
    scan_id: str


class AIConversationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    website_id: Optional[str] = None
    scan_id: Optional[str] = None
    question: str
    answer: str
    provider_used: str
    created_at: datetime
    disclaimer: str = (
        "AppShield AI performs passive, non-invasive configuration checks and does not replace "
        "a comprehensive manual penetration test."
    )


class ReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    website_id: Optional[str] = None
    website_domain: Optional[str] = None
    security_score: Optional[float] = None
    coverage_percentage: Optional[float] = None
    report_format: str = "pdf"
    ai_summary: Optional[str] = None
    created_at: datetime
    report_data: Optional[Dict[str, Any]] = None


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    website_id: str
    website_domain: Optional[str] = None
    scan_id: Optional[str] = None
    type: str
    severity: str
    title: str
    message: str
    is_read: bool
    created_at: datetime


class ScheduleCreate(BaseModel):
    website_id: str
    frequency: str = Field(pattern="^(daily|weekly|monthly|manual)$")
    enabled: bool = True


class ScheduleUpdate(BaseModel):
    frequency: Optional[str] = Field(default=None, pattern="^(daily|weekly|monthly|manual)$")
    enabled: Optional[bool] = None


class ScheduleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    website_id: str
    website_domain: Optional[str] = None
    frequency: str
    enabled: bool
    next_scan_at: Optional[datetime] = None
    last_run_at: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None
