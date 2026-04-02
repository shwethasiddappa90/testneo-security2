"""
Secret Leakage Detection API routes
POST /scan/secrets      — scan pasted code snippet
POST /scan/secrets/zip  — upload zip repo and scan all scannable files
"""

import uuid
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session
from typing import Optional

from backend.database import get_db
from backend.auth.auth import get_current_user
from backend.models.user import User
from backend.models.scan import Scan
from backend.models.secret_finding import SecretFinding
from backend.schemas.schemas import SecretScanRequest, SecretScanResponse, SecretMatch
from backend.security_engines.secrets.scanner import scan_secrets, scan_zip_repo, get_highest_severity
from backend.services.event_bus import event_bus

router = APIRouter(prefix="/scan", tags=["Secret Scanning"])


def _persist_secret_findings(db, scan_id, user_id, findings):
    for f in findings:
        finding = SecretFinding(
            id=str(uuid.uuid4()),
            scan_id=scan_id,
            user_id=user_id,
            secret_type=f["type"],
            filename=f["file"],
            line_number=f["line"],
            masked_value=f["masked_value"],
            value_hash=f["hash"],
            severity=f["severity"],
            rule_id=f["rule_id"],
            context_preview=f.get("context", "")[:200],
        )
        db.add(finding)
    db.commit()


@router.post("/secrets", response_model=SecretScanResponse)
def scan_secrets_text(
    request: SecretScanRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """Scan a pasted code snippet for leaked secrets."""
    scan_id = str(uuid.uuid4())
    user_id = current_user.id if current_user else None

    findings = scan_secrets(request.text, filename=request.filename or "snippet.txt")
    highest = get_highest_severity(findings)

    scan = Scan(
        id=scan_id,
        user_id=user_id,
        scan_type="secrets",
        source="text_input",
        filename=request.filename,
        input_preview=request.text[:200],
        severity=highest if findings else "none",
        findings_count=str(len(findings)),
    )
    db.add(scan)

    if findings:
        _persist_secret_findings(db, scan_id, user_id, findings)
        event_bus.emit(
            db=db,
            event_type="SECRET_LEAK_DETECTED",
            severity=highest,
            module="secret_scanner",
            user_id=user_id,
            scan_id=scan_id,
            source="text_input",
            metadata={
                "total_findings": len(findings),
                "types": list({f["type"] for f in findings}),
            },
        )
    else:
        db.commit()

    return SecretScanResponse(
        scan_id=scan_id,
        found=bool(findings),
        total_findings=len(findings),
        severity=highest,
        findings=[SecretMatch(**f) for f in findings],
    )


@router.post("/secrets/zip", response_model=SecretScanResponse)
async def scan_secrets_zip(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """Upload a zip archive and scan all code files for secrets."""
    if not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip files are accepted")

    zip_bytes = await file.read()
    if len(zip_bytes) > 50 * 1024 * 1024:  # 50 MB
        raise HTTPException(status_code=413, detail="Zip archive too large (max 50 MB)")

    try:
        findings = scan_zip_repo(zip_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    scan_id = str(uuid.uuid4())
    user_id = current_user.id if current_user else None
    highest = get_highest_severity(findings)

    scan = Scan(
        id=scan_id,
        user_id=user_id,
        scan_type="secrets",
        source="zip_upload",
        filename=file.filename,
        severity=highest if findings else "none",
        findings_count=str(len(findings)),
    )
    db.add(scan)

    if findings:
        _persist_secret_findings(db, scan_id, user_id, findings)
        event_bus.emit(
            db=db,
            event_type="SECRET_LEAK_DETECTED",
            severity=highest,
            module="secret_scanner",
            user_id=user_id,
            scan_id=scan_id,
            source="zip_upload",
            metadata={
                "filename": file.filename,
                "total_findings": len(findings),
                "files_with_leaks": list({f["file"] for f in findings}),
            },
        )
    else:
        db.commit()

    return SecretScanResponse(
        scan_id=scan_id,
        found=bool(findings),
        total_findings=len(findings),
        severity=highest,
        findings=[SecretMatch(**f) for f in findings],
    )
