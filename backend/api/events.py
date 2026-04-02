"""
Security Events & Dashboard API routes
GET  /events          — paginated event log
GET  /events/summary  — dashboard summary counts + recent events
GET  /events/{id}     — single event details
"""

import json
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from typing import Optional, List

from backend.database import get_db
from backend.auth.auth import get_current_user
from backend.models.user import User
from backend.models.security_event import SecurityEvent
from backend.models.scan import Scan
from backend.models.pii_finding import PIIFinding
from backend.models.secret_finding import SecretFinding
from backend.models.openapi_finding import OpenAPIFinding
from backend.models.llm_event import LLMEvent
from backend.schemas.schemas import SecurityEventResponse, DashboardSummary

router = APIRouter(prefix="/events", tags=["Events & Dashboard"])


def _event_to_schema(event: SecurityEvent) -> SecurityEventResponse:
    metadata = {}
    if event.metadata_json:
        try:
            metadata = json.loads(event.metadata_json)
        except Exception:
            pass
    return SecurityEventResponse(
        id=event.id,
        event_type=event.event_type,
        severity=event.severity,
        module=event.module,
        user_id=event.user_id,
        scan_id=event.scan_id,
        source=event.source,
        timestamp=event.timestamp,
        metadata=metadata,
    )


@router.get("/summary", response_model=DashboardSummary)
def get_dashboard_summary(
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """Return aggregate counts for the security dashboard."""
    user_filter = {}
    if current_user and not current_user.is_admin:
        user_filter["user_id"] = current_user.id

    def q_events(event_type=None, severity=None):
        query = db.query(func.count(SecurityEvent.id))
        if event_type:
            query = query.filter(SecurityEvent.event_type == event_type)
        if severity:
            query = query.filter(SecurityEvent.severity == severity)
        if "user_id" in user_filter:
            query = query.filter(SecurityEvent.user_id == user_filter["user_id"])
        return query.scalar() or 0

    total_scans = db.query(func.count(Scan.id)).scalar() or 0
    total_pii = db.query(func.count(PIIFinding.id)).scalar() or 0
    total_secrets = db.query(func.count(SecretFinding.id)).scalar() or 0
    total_blocked = (
        db.query(func.count(LLMEvent.id)).filter(LLMEvent.allowed == False).scalar() or 0  # noqa: E712
    )
    total_openapi = db.query(func.count(OpenAPIFinding.id)).scalar() or 0

    recent_query = (
        db.query(SecurityEvent)
        .order_by(desc(SecurityEvent.timestamp))
        .limit(20)
        .all()
    )
    recent_events = [_event_to_schema(e) for e in recent_query]

    return DashboardSummary(
        total_scans=total_scans,
        total_pii_detections=total_pii,
        total_secret_leaks=total_secrets,
        total_blocked_prompts=total_blocked,
        total_openapi_issues=total_openapi,
        critical_events=q_events(severity="critical"),
        high_events=q_events(severity="high"),
        medium_events=q_events(severity="medium"),
        low_events=q_events(severity="low"),
        recent_events=recent_events,
    )


@router.get("", response_model=List[SecurityEventResponse])
def list_events(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = Query(None),
    event_type: Optional[str] = Query(None),
    module: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """Return a paginated, filterable list of security events."""
    query = db.query(SecurityEvent).order_by(desc(SecurityEvent.timestamp))
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if event_type:
        query = query.filter(SecurityEvent.event_type == event_type)
    if module:
        query = query.filter(SecurityEvent.module == module)
    if current_user and not current_user.is_admin:
        query = query.filter(SecurityEvent.user_id == current_user.id)

    events = query.offset(offset).limit(limit).all()
    return [_event_to_schema(e) for e in events]


@router.get("/{event_id}", response_model=SecurityEventResponse)
def get_event(
    event_id: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """Retrieve a single security event by ID."""
    event = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
    if not event:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Event not found")
    return _event_to_schema(event)
