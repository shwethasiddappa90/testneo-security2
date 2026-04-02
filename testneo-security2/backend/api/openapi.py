"""
OpenAPI Security Analyzer API routes
POST /scan/openapi — upload JSON/YAML spec file or paste raw text
"""

import uuid
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session
from typing import Optional

from backend.database import get_db
from backend.auth.auth import get_current_user
from backend.models.user import User
from backend.models.scan import Scan
from backend.models.openapi_finding import OpenAPIFinding
from backend.schemas.schemas import OpenAPIScanResponse, OpenAPIIssue
from backend.security_engines.openapi.analyzer import analyze_openapi
from backend.services.event_bus import event_bus

router = APIRouter(prefix="/scan", tags=["OpenAPI Analysis"])


@router.post("/openapi", response_model=OpenAPIScanResponse)
async def scan_openapi(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """
    Upload an OpenAPI/Swagger spec (JSON or YAML) and receive a security analysis.
    """
    filename = file.filename or "spec.yaml"
    content_type = file.content_type or ""

    # Accept JSON or YAML
    allowed_extensions = {".json", ".yaml", ".yml"}
    import os
    ext = os.path.splitext(filename)[1].lower()
    if ext not in allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type: {ext}. Upload .json, .yaml, or .yml",
        )

    raw_bytes = await file.read()
    if len(raw_bytes) > 5 * 1024 * 1024:  # 5 MB limit
        raise HTTPException(status_code=413, detail="Spec file too large (max 5 MB)")

    try:
        spec_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=422, detail="File is not valid UTF-8 text")

    try:
        result = analyze_openapi(spec_text, filename=filename)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    scan_id = str(uuid.uuid4())
    user_id = current_user.id if current_user else None

    scan = Scan(
        id=scan_id,
        user_id=user_id,
        scan_type="openapi",
        source="api_spec",
        filename=filename,
        severity=result["risk_level"],
        findings_count=str(result["total_issues"]),
    )
    db.add(scan)

    # Persist each issue
    for issue in result["issues"]:
        finding = OpenAPIFinding(
            id=str(uuid.uuid4()),
            scan_id=scan_id,
            user_id=user_id,
            api_path=issue["path"],
            method=issue["method"],
            issue=issue["issue"],
            severity=issue["severity"],
            owasp_ref=issue.get("owasp_ref"),
            security_score=result["score"],
            spec_title=result["spec_title"],
        )
        db.add(finding)

    event_bus.emit(
        db=db,
        event_type="OPENAPI_SECURITY_ANALYZED",
        severity=result["risk_level"],
        module="openapi_analyzer",
        user_id=user_id,
        scan_id=scan_id,
        source="api_spec",
        metadata={
            "spec_title": result["spec_title"],
            "score": result["score"],
            "total_issues": result["total_issues"],
            "endpoints_analyzed": result["endpoints_analyzed"],
        },
    )

    return OpenAPIScanResponse(
        scan_id=scan_id,
        spec_title=result["spec_title"],
        score=result["score"],
        risk_level=result["risk_level"],
        issues=[OpenAPIIssue(**i) for i in result["issues"]],
        total_issues=result["total_issues"],
        auth_schemes=result["auth_schemes"],
    )
