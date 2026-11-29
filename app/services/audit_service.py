import logging

from flask import request

from app.extensions import db
from app.models.audit_event import AuditEvent


logger = logging.getLogger(__name__)


def record_audit_event(
    event_type: str,
    outcome: str,
    actor_id: int | None = None,
    target_identifier: str | None = None,
    commit: bool = True,
) -> None:
    safe_event = (event_type or "unknown")[:64]
    safe_outcome = (outcome or "unknown")[:20]
    safe_target = target_identifier[:255] if target_identifier else None

    try:
        event = AuditEvent(
            actor_id=actor_id,
            event_type=safe_event,
            target_identifier=safe_target,
            outcome=safe_outcome,
        )
        db.session.add(event)
        if commit:
            db.session.commit()
    except Exception:
        db.session.rollback()
        logger.exception(
            "Failed to persist audit event type=%s path=%s",
            safe_event,
            request.path if request else "cli",
        )
