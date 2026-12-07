from datetime import datetime, timezone
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask_login import UserMixin

from app.extensions import db, password_hasher


ROLE_USER = "user"
ROLE_ADMIN = "admin"
VALID_ROLES = (ROLE_USER, ROLE_ADMIN)

STATUS_ACTIVE = "active"
STATUS_SUSPENDED = "suspended"
VALID_STATUSES = (STATUS_ACTIVE, STATUS_SUSPENDED)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default=ROLE_USER, index=True)
    account_status = db.Column(
        db.String(20), nullable=False, default=STATUS_ACTIVE, index=True
    )
    created_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now
    )

    notes = db.relationship(
        "Note",
        back_populates="owner",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="dynamic",
    )
    audit_events = db.relationship(
        "AuditEvent",
        back_populates="actor",
        passive_deletes=True,
        lazy="dynamic",
    )

    def set_password(self, raw_password: str) -> None:
        self.password_hash = password_hasher.hash(raw_password)

    def verify_password(self, raw_password: str) -> bool:
        if not raw_password or not self.password_hash:
            return False
        try:
            valid = password_hasher.verify(self.password_hash, raw_password)
            if valid and password_hasher.check_needs_rehash(self.password_hash):
                self.password_hash = password_hasher.hash(raw_password)
            return valid
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            return False

    @property
    def is_active(self) -> bool:
        return self.account_status == STATUS_ACTIVE

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r} role={self.role!r}>"
