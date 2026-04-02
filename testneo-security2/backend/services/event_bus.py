"""
TestNeo Security Track — Security Event Bus
Central service that all modules use to emit structured security events.
Events are written to the DB and optionally to a JSONL log file.
"""

import json
import uuid
import logging
import os
from datetime import datetime
from typing import Optional
from sqlalchemy.orm import Session

from backend.models.security_event import SecurityEvent

logger = logging.getLogger("testneo.event_bus")

# Optional file sink — useful for SIEM forwarding
EVENT_LOG_PATH = os.getenv("EVENT_LOG_PATH", "observability/security_events.jsonl")


class EventBus:
    """
    Singleton-style event bus. Import and call emit() from any module.
    """

    def emit(
        self,
        db: Session,
        event_type: str,
        severity: str,
        module: str,
        user_id: Optional[str] = None,
        scan_id: Optional[str] = None,
        source: Optional[str] = None,
        metadata: Optional[dict] = None,
    ) -> SecurityEvent:
        """
        Emit a security event to the database and log file.

        Args:
            db: Active SQLAlchemy session
            event_type: e.g. PII_DETECTED, SECRET_LEAK_DETECTED, PROMPT_BLOCKED
            severity: low | medium | high | critical
            module: pii_engine | secret_scanner | openapi_analyzer | llm_guard
            user_id: authenticated user ID (optional)
            scan_id: associated scan ID (optional)
            source: text_input | pdf_upload | zip_upload | api_spec | llm_input
            metadata: arbitrary extra structured data

        Returns:
            Persisted SecurityEvent ORM object
        """
        event_id = str(uuid.uuid4())
        timestamp = datetime.utcnow()

        event = SecurityEvent(
            id=event_id,
            event_type=event_type,
            severity=severity,
            module=module,
            user_id=user_id,
            scan_id=scan_id,
            source=source,
            metadata_json=json.dumps(metadata or {}),
            timestamp=timestamp,
        )

        db.add(event)
        db.commit()
        db.refresh(event)

        # Structured log entry
        log_record = {
            "event_id": event_id,
            "event_type": event_type,
            "timestamp": timestamp.isoformat() + "Z",
            "severity": severity,
            "module": module,
            "user_id": user_id,
            "scan_id": scan_id,
            "source": source,
            "metadata": metadata or {},
        }

        logger.info("SECURITY_EVENT %s", json.dumps(log_record))
        self._write_to_file(log_record)

        return event

    def _write_to_file(self, record: dict) -> None:
        """Append JSON line to event log file (fire-and-forget; errors are non-fatal)."""
        try:
            os.makedirs(os.path.dirname(EVENT_LOG_PATH), exist_ok=True)
            with open(EVENT_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to write event to file: %s", exc)


# Module-level singleton
event_bus = EventBus()
