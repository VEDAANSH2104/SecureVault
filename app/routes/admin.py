from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import func, or_

from app.extensions import db
from app.forms.auth_forms import CSRFActionForm
from app.models.audit_event import AuditEvent
from app.models.user import STATUS_ACTIVE, STATUS_SUSPENDED, User
from app.security.decorators import admin_required
from app.services.audit_service import record_audit_event


admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/dashboard")
@login_required
@admin_required
def dashboard():
    total_users = User.query.count()
    active_users = User.query.filter_by(account_status=STATUS_ACTIVE).count()
    suspended_users = User.query.filter_by(account_status=STATUS_SUSPENDED).count()
    total_events = AuditEvent.query.count()
    recent_events = (
        AuditEvent.query.order_by(AuditEvent.timestamp.desc(), AuditEvent.id.desc())
        .limit(10)
        .all()
    )

    return render_template(
        "admin/dashboard.html",
        total_users=total_users,
        active_users=active_users,
        suspended_users=suspended_users,
        total_events=total_events,
        recent_events=recent_events,
    )


@admin_bp.route("/users")
@login_required
@admin_required
def users():
    query_text = request.args.get("q", "", type=str).strip()
    status_filter = request.args.get("status", "", type=str).strip().lower()

    user_query = User.query
    if query_text:
        pattern = f"%{query_text.lower()}%"
        user_query = user_query.filter(
            or_(
                func.lower(User.username).like(pattern),
                func.lower(User.email).like(pattern),
            )
        )
    if status_filter in {STATUS_ACTIVE, STATUS_SUSPENDED}:
        user_query = user_query.filter(User.account_status == status_filter)

    user_list = user_query.order_by(User.created_at.desc(), User.id.asc()).all()
    action_form = CSRFActionForm()

    return render_template(
        "admin/users.html",
        users=user_list,
        query_text=query_text,
        status_filter=status_filter,
        action_form=action_form,
    )


@admin_bp.route("/users/<int:user_id>/suspend", methods=["POST"])
@login_required
@admin_required
def suspend_user(user_id: int):
    form = CSRFActionForm()
    if not form.validate_on_submit():
        flash("Invalid administrative action request.", "danger")
        return redirect(url_for("admin.users"))

    target_user = db.session.get(User, user_id)
    if target_user is None:
        abort(404)

    if target_user.id == current_user.id:
        record_audit_event(
            event_type="admin_self_suspend_blocked",
            outcome="denied",
            actor_id=current_user.id,
            target_identifier=f"user:{target_user.id}:{target_user.username}",
        )
        flash("You cannot suspend your own active administrator account.", "warning")
        return redirect(url_for("admin.users"))

    if target_user.account_status == STATUS_SUSPENDED:
        flash(f"Account '{target_user.username}' is already suspended.", "info")
        return redirect(url_for("admin.users"))

    target_user.account_status = STATUS_SUSPENDED
    db.session.commit()

    record_audit_event(
        event_type="user_suspended",
        outcome="success",
        actor_id=current_user.id,
        target_identifier=f"user:{target_user.id}:{target_user.username}",
    )
    flash(f"User '{target_user.username}' has been suspended.", "warning")
    return redirect(url_for("admin.users"))


@admin_bp.route("/users/<int:user_id>/reactivate", methods=["POST"])
@login_required
@admin_required
def reactivate_user(user_id: int):
    form = CSRFActionForm()
    if not form.validate_on_submit():
        flash("Invalid administrative action request.", "danger")
        return redirect(url_for("admin.users"))

    target_user = db.session.get(User, user_id)
    if target_user is None:
        abort(404)

    if target_user.account_status == STATUS_ACTIVE:
        flash(f"Account '{target_user.username}' is already active.", "info")
        return redirect(url_for("admin.users"))

    target_user.account_status = STATUS_ACTIVE
    db.session.commit()

    record_audit_event(
        event_type="user_reactivated",
        outcome="success",
        actor_id=current_user.id,
        target_identifier=f"user:{target_user.id}:{target_user.username}",
    )
    flash(f"User '{target_user.username}' has been reactivated.", "success")
    return redirect(url_for("admin.users"))


@admin_bp.route("/audit-logs")
@login_required
@admin_required
def audit_logs():
    event_filter = request.args.get("event_type", "", type=str).strip()
    outcome_filter = request.args.get("outcome", "", type=str).strip().lower()
    page = max(1, request.args.get("page", 1, type=int))

    query = AuditEvent.query
    if event_filter:
        query = query.filter(
            func.lower(AuditEvent.event_type).like(f"%{event_filter.lower()}%")
        )
    if outcome_filter in {"success", "failure", "denied"}:
        query = query.filter(AuditEvent.outcome == outcome_filter)

    pagination = query.order_by(
        AuditEvent.timestamp.desc(), AuditEvent.id.desc()
    ).paginate(page=page, per_page=25, error_out=False)

    return render_template(
        "admin/audit_logs.html",
        events=pagination.items,
        pagination=pagination,
        event_filter=event_filter,
        outcome_filter=outcome_filter,
    )
