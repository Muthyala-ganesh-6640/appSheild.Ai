from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional

CheckStatus = Literal["passed", "warning", "failed", "skipped", "unknown"]
SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
CategoryName = Literal["ssl", "headers", "cookies", "http_config", "dns"]


@dataclass
class CheckResult:
    category: CategoryName
    check_key: str
    title: str
    description: str
    severity: SeverityLevel
    status: CheckStatus
    evidence: Dict[str, Any] = field(default_factory=dict)
    recommendation: Optional[str] = None
    weight: float = 0.0
    applicable: bool = True


@dataclass
class HttpFetchResult:
    url: str
    final_url: str
    status_code: int
    headers: Dict[str, str]
    set_cookie_headers: List[str]
    body_text: str
    redirect_chain: List[Dict[str, Any]]
    scheme: str
    error: Optional[str] = None
