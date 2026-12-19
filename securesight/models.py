"""Shared data contract for SecureSight AI (frozen after hour 1).

Rule: adding fields WITH DEFAULTS is allowed after announcing in the group chat.
Renaming or removing fields is not allowed.
"""
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class ScopeError(Exception):
    """Raised when a target or request is not authorized / out of scope."""


class Severity(str, Enum):
    CRITICAL = "Critical"; HIGH = "High"; MEDIUM = "Medium"; LOW = "Low"; INFO = "Informational"


class Confidence(str, Enum):
    HIGH = "High"; MEDIUM = "Medium"; LOW = "Low"


class Verification(str, Enum):
    CONFIRMED = "Confirmed observation"
    POTENTIAL = "Potential risk"
    MANUAL = "Needs manual verification"


class CookieData(BaseModel):
    name: str
    value_masked: str            # never store raw value
    secure: bool = False
    httponly: bool = False
    samesite: Optional[str] = None
    domain: Optional[str] = None
    path: Optional[str] = None
    url: str                     # page that set it
    likely_session: bool = False # set by crawler heuristic (name contains sess, sid, token, auth...)
    expires: Optional[str] = None            # added by P1 (default)


class FormData(BaseModel):
    page_url: str
    action: str                  # resolved absolute URL
    method: str                  # GET / POST
    input_types: list[str] = Field(default_factory=list)  # e.g. ["text","password","email"]
    has_password: bool = False
    has_csrf_token: bool = False       # added by P1 (default): hidden input named csrf/xsrf/token...
    is_external_action: bool = False   # added by P1 (default): action outside the scanned origin


class PageData(BaseModel):
    url: str                     # URL that was requested
    final_url: str               # URL after in-scope redirects
    status_code: Optional[int] = None   # None = request failed
    headers: dict[str, str] = Field(default_factory=dict)  # lower-cased keys
    title: Optional[str] = None
    html: str = ""               # truncated to 500 KB
    links: list[str] = Field(default_factory=list)
    forms: list[FormData] = Field(default_factory=list)
    cookies: list[CookieData] = Field(default_factory=list)
    resource_urls: list[str] = Field(default_factory=list)  # script/img/css/iframe/link src values (absolute)
    technologies: list[str] = Field(default_factory=list)
    depth: int = 0
    tls_info: Optional[dict] = None  # {"verified","error","expires","issuer","error_kind","protocol"}
    error: Optional[str] = None
    error_kind: Optional[str] = None                        # added by P1 (default)
    limitations: list[str] = Field(default_factory=list)    # added by P1 (default)


class Finding(BaseModel):
    id: str                      # stable hash: check_id + normalized url + key detail
    check_id: str                # e.g. "HDR_CSP_MISSING"
    title: str
    severity: Severity
    confidence: Confidence
    url: str
    category: str                # "Transport", "Security Headers", "Cookies", "Content", "Information Disclosure"
    evidence: str                # actual observed data, masked
    explanation: str
    impact: str
    remediation: str
    verification: Verification
    affected_urls: list[str] = Field(default_factory=list)  # filled by dedupe


class ScanConfig(BaseModel):
    target_url: str
    max_pages: int = 10          # hard cap 20
    authorized: bool = False
    max_depth: int = 2           # added by P1 (default); hard cap 2


class ScanResult(BaseModel):
    config: ScanConfig
    status: str                  # "idle" | "running" | "completed" | "failed" | "blocked"
    pages: list[PageData] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    started_at: Optional[str] = None
    finished_at: Optional[str] = None


class Priority(BaseModel):
    rank: int
    finding_id: str
    reason: str
    recommended_action: str


class Assessment(BaseModel):
    mode: str                    # "ai" or "fallback"
    overall_rating: str          # e.g. "Needs Attention"
    summary: str
    priorities: list[Priority] = Field(default_factory=list)
    tool_trace: list[dict] = Field(default_factory=list)  # which tools agent selected
