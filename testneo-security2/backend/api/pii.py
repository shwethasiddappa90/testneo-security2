"""
PII Detection API routes
POST /scan/pii         — scan text for PII
POST /scan/pii/pdf     — upload PDF and scan extracted text
"""

import uuid
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session
from typing import Optional

from backend.database import get_db
from backend.auth.auth import get_current_user
from backend.models.user import User
from backend.models.scan import Scan
from backend.models.pii_finding import PIIFinding
from backend.schemas.schemas import PIIScanRequest, PIIScanResponse, PIIMatch
from backend.security_engines.pii.detector import detect_pii, extract_pdf_text
from backend.services.event_bus import event_bus

router = APIRouter(prefix="/scan", tags=["PII Detection"])


def _persist_findings(db, scan_id, user_id, result, source):
    """Save PII findings to DB."""
    for match in result["matches"]:
        finding = PIIFinding(
            id=str(uuid.uuid4()),
            scan_id=scan_id,
            user_id=user_id,
            pii_type=match["type"],
            masked_value=match["masked"],
            value_hash=match["hash"],
            severity=next(
                (r["severity"] for r in __import__(
                    "backend.security_engines.pii.detector",
                    fromlist=["PII_PATTERNS"]
                ).PII_PATTERNS if r["id"] == match["type"]),
                "medium",
            ),
            source=source,
        )
        db.add(finding)
    db.commit()


@router.post("/pii", response_model=PIIScanResponse)
def scan_pii_text(
    request: PIIScanRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """
    Scan submitted text for PII.
    Returns masked matches with severity assessment.
    """
    scan_id = str(uuid.uuid4())
    user_id = current_user.id if current_user else None

    result = detect_pii(request.text)

    # Persist scan record
    scan = Scan(
        id=scan_id,
        user_id=user_id,
        scan_type="pii",
        source=request.source or "text_input",
        input_preview=request.text[:200],
        severity=result["severity"] if result["found"] else "none",
        findings_count=str(len(result["matches"])),
    )
    db.add(scan)

    if result["found"]:
        for match in result["matches"]:
            finding = PIIFinding(
                id=str(uuid.uuid4()),
                scan_id=scan_id,
                user_id=user_id,
                pii_type=match["type"],
                masked_value=match["masked"],
                value_hash=match["hash"],
                severity=result["severity"],
                source=request.source or "text_input",
                context_preview=request.text[:200],
            )
            db.add(finding)

        event_bus.emit(
            db=db,
            event_type="PII_DETECTED",
            severity=result["severity"],
            module="pii_engine",
            user_id=user_id,
            scan_id=scan_id,
            source=request.source or "text_input",
            metadata={
                "types_found": result["types"],
                "match_count": len(result["matches"]),
            },
        )
    else:
        db.commit()

    return PIIScanResponse(
        scan_id=scan_id,
        found=result["found"],
        types=result["types"],
        severity=result["severity"] if result["found"] else "none",
        matches=[PIIMatch(**m) for m in result["matches"]],
        total_findings=len(result["matches"]),
        source=request.source or "text_input",
    )


@router.post("/pii/pdf", response_model=PIIScanResponse)
async def scan_pii_pdf(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user),
):
    """
    Upload a PDF, extract text, and scan for PII.
    """
    if not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Only PDF files are accepted")

    file_bytes = await file.read()
    if len(file_bytes) > 10 * 1024 * 1024:  # 10 MB limit
        raise HTTPException(status_code=413, detail="PDF too large (max 10 MB)")

    try:
        text = extract_pdf_text(file_bytes)
    except RuntimeError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    scan_id = str(uuid.uuid4())
    user_id = current_user.id if current_user else None

    result = detect_pii(text)

    scan = Scan(
        id=scan_id,
        user_id=user_id,
        scan_type="pii",
        source="pdf_upload",
        filename=file.filename,
        input_preview=text[:200],
        severity=result["severity"] if result["found"] else "none",
        findings_count=str(len(result["matches"])),
    )
    db.add(scan)

    if result["found"]:
        for match in result["matches"]:
            finding = PIIFinding(
                id=str(uuid.uuid4()),
                scan_id=scan_id,
                user_id=user_id,
                pii_type=match["type"],
                masked_value=match["masked"],
                value_hash=match["hash"],
                severity=result["severity"],
                source="pdf_upload",
            )
            db.add(finding)

        event_bus.emit(
            db=db,
            event_type="PII_DETECTED",
            severity=result["severity"],
            module="pii_engine",
            user_id=user_id,
            scan_id=scan_id,
            source="pdf_upload",
            metadata={
                "filename": file.filename,
                "types_found": result["types"],
                "match_count": len(result["matches"]),
            },
        )
    else:
        db.commit()

    return PIIScanResponse(
        scan_id=scan_id,
        found=result["found"],
        types=result["types"],
        severity=result["severity"] if result["found"] else "none",
        matches=[PIIMatch(**m) for m in result["matches"]],
        total_findings=len(result["matches"]),
        source="pdf_upload",
    )
