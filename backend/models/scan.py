"""
Scan ORM model — tracks each scan run by a user.
"""

import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Text, Enum
from backend.database import Base
import enum


class ScanType(str, enum.Enum):
    PII = "pii"
    SECRETS = "secrets"
    OPENAPI = "openapi"
    LLM_INPUT = "llm_input"
    LLM_OUTPUT = "llm_output"


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETE = "complete"
    FAILED = "failed"


def generate_uuid():
    return str(uuid.uuid4())


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=generate_uuid)
    user_id = Column(String, nullable=True, index=True)
    scan_type = Column(String, nullable=False)  # ScanType values
    status = Column(String, default=ScanStatus.COMPLETE)
    source = Column(String, nullable=True)  # "text_input", "pdf_upload", "zip_upload", "api_spec"
    filename = Column(String, nullable=True)
    input_preview = Column(Text, nullable=True)  # first 200 chars of input, not stored in full
    severity = Column(String, nullable=True)  # highest severity found
    findings_count = Column(String, default="0")
    created_at = Column(DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f"<Scan id={self.id} type={self.scan_type} status={self.status}>"
