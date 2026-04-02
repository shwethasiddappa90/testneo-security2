"""
PII Finding ORM model.
"""

import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Text, Integer
from backend.database import Base


def generate_uuid():
    return str(uuid.uuid4())


class PIIFinding(Base):
    __tablename__ = "pii_findings"

    id = Column(String, primary_key=True, default=generate_uuid)
    scan_id = Column(String, nullable=False, index=True)
    user_id = Column(String, nullable=True, index=True)
    pii_type = Column(String, nullable=False)         # EMAIL, PHONE, AADHAAR, PAN, SSN, etc.
    masked_value = Column(String, nullable=False)      # j***@example.com
    value_hash = Column(String, nullable=False)        # SHA-256 of original value
    severity = Column(String, nullable=False)          # low, medium, high, critical
    source = Column(String, nullable=True)             # text_input, pdf_upload, etc.
    context_preview = Column(Text, nullable=True)      # surrounding text snippet (sanitized)
    line_number = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f"<PIIFinding type={self.pii_type} severity={self.severity}>"
