"""
Pydantic schemas for Auth, Users, and common responses.
"""

from pydantic import BaseModel, EmailStr, field_validator
from typing import Optional
from datetime import datetime


# ---------------------------------------------------------------------------
# Auth schemas
# ---------------------------------------------------------------------------

class UserRegisterRequest(BaseModel):
    email: EmailStr
    password: str
    full_name: Optional[str] = None

    @field_validator("password")
    @classmethod
    def password_strength(cls, v):
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters")
        return v


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: str
    email: str


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: Optional[str]
    is_active: bool
    is_admin: bool
    created_at: datetime

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# PII schemas
# ---------------------------------------------------------------------------

class PIIMatch(BaseModel):
    type: str
    value: str          # original (only returned in-memory, never stored raw)
    masked: str         # j***@example.com
    hash: str           # sha256 of original


class PIIScanRequest(BaseModel):
    text: str
    source: Optional[str] = "text_input"


class PIIScanResponse(BaseModel):
    scan_id: str
    found: bool
    types: list[str]
    severity: str
    matches: list[PIIMatch]
    total_findings: int
    source: str


# ---------------------------------------------------------------------------
# Secret scanning schemas
# ---------------------------------------------------------------------------

class SecretMatch(BaseModel):
    file: str
    line: int
    type: str
    severity: str
    masked_value: str
    rule_id: str
    context: Optional[str] = None


class SecretScanRequest(BaseModel):
    text: str
    filename: Optional[str] = "snippet.txt"


class SecretScanResponse(BaseModel):
    scan_id: str
    found: bool
    total_findings: int
    severity: str          # highest severity across all findings
    findings: list[SecretMatch]


# ---------------------------------------------------------------------------
# OpenAPI schemas
# ---------------------------------------------------------------------------

class OpenAPIIssue(BaseModel):
    path: str
    method: str
    issue: str
    severity: str
    owasp_ref: Optional[str] = None


class OpenAPIScanResponse(BaseModel):
    scan_id: str
    spec_title: str
    score: int             # 0–100
    risk_level: str        # low / medium / high / critical
    issues: list[OpenAPIIssue]
    total_issues: int
    auth_schemes: list[str]


# ---------------------------------------------------------------------------
# LLM Guard schemas
# ---------------------------------------------------------------------------

class LLMInputCheckRequest(BaseModel):
    prompt: str
    session_id: Optional[str] = None


class LLMOutputCheckRequest(BaseModel):
    response: str
    session_id: Optional[str] = None


class LLMGuardResponse(BaseModel):
    allowed: bool
    reason: Optional[str] = None
    risk_score: int        # 0–100
    findings: Optional[list] = None


# ---------------------------------------------------------------------------
# Events / Dashboard schemas
# ---------------------------------------------------------------------------

class SecurityEventResponse(BaseModel):
    id: str
    event_type: str
    severity: str
    module: str
    user_id: Optional[str]
    scan_id: Optional[str]
    source: Optional[str]
    timestamp: datetime
    metadata: Optional[dict] = None

    model_config = {"from_attributes": True}


class DashboardSummary(BaseModel):
    total_scans: int
    total_pii_detections: int
    total_secret_leaks: int
    total_blocked_prompts: int
    total_openapi_issues: int
    critical_events: int
    high_events: int
    medium_events: int
    low_events: int
    recent_events: list[SecurityEventResponse]
