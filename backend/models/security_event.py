"""
Security Event ORM model — canonical event log emitted by all modules.
"""

import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Text
from backend.database import Base


def generate_uuid():
    return str(uuid.uuid4())


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(String, primary_key=True, default=generate_uuid)
    event_type = Column(String, nullable=False, index=True)   # PII_DETECTED, SECRET_LEAK_DETECTED, etc.
    severity = Column(String, nullable=False, index=True)     # low, medium, high, critical
    module = Column(String, nullable=False)                    # pii_engine, secret_scanner, etc.
    user_id = Column(String, nullable=True, index=True)
    scan_id = Column(String, nullable=True, index=True)
    source = Column(String, nullable=True)                    # text_input, pdf_upload, zip_upload, etc.
    metadata_json = Column(Text, nullable=True)               # JSON-encoded extra fields
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

    def __repr__(self):
        return f"<SecurityEvent type={self.event_type} severity={self.severity}>"
