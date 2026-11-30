from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    website_id: Optional[str] = None
    category: str
    check_key: str
    title: str
    description: str
    severity: str
    status: str
    evidence: Optional[Dict[str, Any]] = None
    recommendation: Optional[str] = None
    created_at: datetime


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    website_id: str
    website_domain: Optional[str] = None
    status: str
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
    started_at: datetime
    completed_at: Optional[datetime] = None
    created_at: Optional[datetime] = None


class ScanDetailResponse(ScanResponse):
    findings: List[FindingResponse] = []
    comparison: Optional[Dict[str, Any]] = None


class PaginatedScansResponse(BaseModel):
    items: List[ScanResponse]
    total: int
    page: int
    page_size: int
