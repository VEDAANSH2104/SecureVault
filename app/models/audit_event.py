from datetime import datetime, timezone

from app.extensions import db


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AuditEvent(db.Model):

    __tablename__ = "audit_events"

    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_type = db.Column(db.String(64), nullable=False, index=True)
    target_identifier = db.Column(db.String(255), nullable=True)
    outcome = db.Column(db.String(20), nullable=False, index=True)
    timestamp = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    actor = db.relationship("User", back_populates="audit_events")

    def __repr__(self) -> str:
        return (
            f"<AuditEvent id={self.id} event_type={self.event_type!r} "
            f"outcome={self.outcome!r}>"
        )
