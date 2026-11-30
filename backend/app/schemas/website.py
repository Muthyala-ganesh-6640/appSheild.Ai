from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class WebsiteCreate(BaseModel):
    url: str = Field(min_length=3, max_length=512, description="Domain or HTTP(S) URL owned/authorized by user")
    verification_method: Literal["dns_txt", "http_well_known"] = "dns_txt"


class WebsiteVerifyRequest(BaseModel):
    method: Optional[Literal["dns_txt", "http_well_known"]] = None


class VerificationInstructions(BaseModel):
    dns_txt_host: str
    dns_txt_value: str
    http_well_known_url: str
    http_well_known_content: str


class WebsiteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    domain: str
    display_url: str
    verification_token: str
    verification_method: str
    verification_status: str
    verification_status_label: Optional[str] = None
    verification_url: Optional[str] = None
    last_verification_attempt: Optional[datetime] = None
    verification_error: Optional[str] = None
    verified_at: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None
    latest_score: Optional[float] = None
    latest_grade: Optional[str] = None
    latest_scan_status: Optional[str] = None
    last_scan_at: Optional[datetime] = None
    is_demo: bool = False
    is_simulated: bool = False
    demo_status_label: Optional[str] = None
    verification_instructions: Optional[VerificationInstructions] = None


class WebsiteVerifyResponse(BaseModel):
    verified: bool
    method: str
    status: str
    status_label: str
    checked_url: str
    http_status: Optional[int] = None
    content_type: Optional[str] = None
    message: str
    website: WebsiteResponse
