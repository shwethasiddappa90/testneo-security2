"""
LLM Event ORM model — stores prompt/response guard decisions.
"""

import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Boolean, Text, Integer
from backend.database import Base


def generate_uuid():
    return str(uuid.uuid4())


class LLMEvent(Base):
    __tablename__ = "llm_events"

    id = Column(String, primary_key=True, default=generate_uuid)
    user_id = Column(String, nullable=True, index=True)
    direction = Column(String, nullable=False)         # "input" or "output"
    allowed = Column(Boolean, default=True)
    reason = Column(String, nullable=True)             # PROMPT_INJECTION_DETECTED, etc.
    risk_score = Column(Integer, default=0)            # 0–100
    input_preview = Column(Text, nullable=True)        # first 200 chars (sanitized)
    findings_count = Column(Integer, default=0)
    session_id = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f"<LLMEvent direction={self.direction} allowed={self.allowed} reason={self.reason}>"
