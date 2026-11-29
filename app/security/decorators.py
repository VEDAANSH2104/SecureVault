from functools import wraps
from flask import abort, flash, redirect, request, url_for
from flask_login import current_user, logout_user

from app.services.audit_service import record_audit_event


def active_user_required(view_func):

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for("auth.login"))
        if not current_user.is_active:
            actor_id = current_user.id
            record_audit_event(
                event_type="suspended_access_blocked",
                outcome="denied",
                actor_id=actor_id,
                target_identifier=request.path,
            )
            logout_user()
            flash(
                "Your account is currently suspended. Please contact an administrator.",
                "danger",
            )
            return redirect(url_for("auth.login"))
        return view_func(*args, **kwargs)

    return wrapped


def admin_required(view_func):

    @wraps(view_func)
    @active_user_required
    def wrapped(*args, **kwargs):
        if not current_user.is_admin:
            record_audit_event(
                event_type="unauthorized_admin_access",
                outcome="denied",
                actor_id=current_user.id,
                target_identifier=request.path,
            )
            abort(403)
        return view_func(*args, **kwargs)

    return wrapped
