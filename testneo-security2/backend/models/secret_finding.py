"""
Secret Finding ORM model.
"""

import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Integer, Text
from backend.database import Base


def generate_uuid():
    return str(uuid.uuid4())


class SecretFinding(Base):
    __tablename__ = "secret_findings"

    id = Column(String, primary_key=True, default=generate_uuid)
    scan_id = Column(String, nullable=False, index=True)
    user_id = Column(String, nullable=True, index=True)
    secret_type = Column(String, nullable=False)   # OPENAI_KEY, AWS_KEY, JWT, etc.
    filename = Column(String, nullable=True)
    line_number = Column(Integer, nullable=True)
    masked_value = Column(String, nullable=True)   # sk-****...
    value_hash = Column(String, nullable=True)     # SHA-256 of matched value
    severity = Column(String, nullable=False)      # critical / high / medium
    rule_id = Column(String, nullable=True)        # which rule matched
    context_preview = Column(Text, nullable=True)  # surrounding code snippet
    created_at = Column(DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f"<SecretFinding type={self.secret_type} file={self.filename} line={self.line_number}>"
