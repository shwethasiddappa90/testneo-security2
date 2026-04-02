"""
LLM Security Guard API routes
POST /llm/check-input   — guard an incoming prompt before sending to LLM
POST /llm/check-output  — guard an LLM response before delivering to user
"""

import uuid
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import Optional

from backend.database import get_db
from backend.auth.auth import get_current_user
from backend.models.user import User
from backend.models.llm_event import LLMEvent
from backend.schemas.schemas import (
    LLMInputCheckRequest, LLMOutputCheckRequest, LLMGuardResponse
)
from backend.security_engines.llm_guard.guard import check_input, check_output
from backend.services.event_bus import event_bus

router = APIRouter(prefix="/llm", tags=["LLM Guard"])


@router.post("/check-input", response_model=LLMGuardResponse)
def guard_llm_input(
    request: LLMInputCheckRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """
    Guard an LLM input prompt.
    Returns {allowed: false} if prompt injection or jailbreak attempt detected.
    """
    user_id = current_user.id if current_user else None
    result = check_input(
        prompt=request.prompt,
        user_id=user_id,
        session_id=request.session_id,
    )

    llm_event = LLMEvent(
        id=str(uuid.uuid4()),
        user_id=user_id,
        direction="input",
        allowed=result["allowed"],
        reason=result.get("reason"),
        risk_score=result["risk_score"],
        input_preview=request.prompt[:200],
        findings_count=len(result.get("triggers", [])),
        session_id=request.session_id,
    )
    db.add(llm_event)

    if not result["allowed"]:
        event_bus.emit(
            db=db,
            event_type="PROMPT_BLOCKED",
            severity="critical" if result["risk_score"] >= 80 else "high",
            module="llm_guard",
            user_id=user_id,
            source="llm_input",
            metadata={
                "reason": result.get("reason"),
                "risk_score": result["risk_score"],
                "triggers": len(result.get("triggers", [])),
                "session_id": request.session_id,
            },
        )
    elif result.get("has_pii"):
        event_bus.emit(
            db=db,
            event_type="PII_IN_PROMPT",
            severity="medium",
            module="llm_guard",
            user_id=user_id,
            source="llm_input",
            metadata={"pii_types": result.get("pii_types", [])},
        )
    else:
        db.commit()

    return LLMGuardResponse(
        allowed=result["allowed"],
        reason=result.get("reason"),
        risk_score=result["risk_score"],
        findings=result.get("triggers", []),
    )


@router.post("/check-output", response_model=LLMGuardResponse)
def guard_llm_output(
    request: LLMOutputCheckRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """
    Guard an LLM response before delivering to the user.
    Scans for PII and secrets in the response.
    """
    user_id = current_user.id if current_user else None
    result = check_output(
        response=request.response,
        user_id=user_id,
        session_id=request.session_id,
    )

    total_findings = (
        len(result["findings"]["pii"]) + len(result["findings"]["secrets"])
    )

    llm_event = LLMEvent(
        id=str(uuid.uuid4()),
        user_id=user_id,
        direction="output",
        allowed=result["allowed"],
        reason=result.get("reason"),
        risk_score=result["risk_score"],
        input_preview=request.response[:200],
        findings_count=total_findings,
        session_id=request.session_id,
    )
    db.add(llm_event)

    if not result["allowed"]:
        event_bus.emit(
            db=db,
            event_type="UNSAFE_LLM_OUTPUT",
            severity="critical" if result["risk_score"] >= 80 else "high",
            module="llm_guard",
            user_id=user_id,
            source="llm_output",
            metadata={
                "reason": result.get("reason"),
                "pii_count": len(result["findings"]["pii"]),
                "secret_count": len(result["findings"]["secrets"]),
            },
        )
    else:
        db.commit()

    return LLMGuardResponse(
        allowed=result["allowed"],
        reason=result.get("reason"),
        risk_score=result["risk_score"],
        findings=[result["findings"]],
    )
