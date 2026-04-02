"""
OpenAPI Finding ORM model.
"""

import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Integer, Text
from backend.database import Base


def generate_uuid():
    return str(uuid.uuid4())


class OpenAPIFinding(Base):
    __tablename__ = "openapi_findings"

    id = Column(String, primary_key=True, default=generate_uuid)
    scan_id = Column(String, nullable=False, index=True)
    user_id = Column(String, nullable=True, index=True)
    api_path = Column(String, nullable=True)       # /admin/users
    method = Column(String, nullable=True)         # GET, POST, etc.
    issue = Column(String, nullable=False)         # "Missing authentication"
    severity = Column(String, nullable=False)      # high / medium / low
    owasp_ref = Column(String, nullable=True)      # e.g. "API2:2023"
    security_score = Column(Integer, nullable=True)  # 0-100 for this scan
    spec_title = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f"<OpenAPIFinding path={self.api_path} issue={self.issue}>"
