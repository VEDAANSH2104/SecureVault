from urllib.parse import urlsplit

from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import func, or_

from app.extensions import db, limiter, password_hasher
from app.forms.auth_forms import CSRFActionForm, LoginForm, RegistrationForm
from app.models.note import Note
from app.models.user import ROLE_USER, STATUS_ACTIVE, User
from app.security.decorators import active_user_required
from app.services.audit_service import record_audit_event


auth_bp = Blueprint("auth", __name__, url_prefix="/auth")

_DUMMY_HASH = password_hasher.hash("SecureVault-Timing-Mitigation-9#Kz")


def _verify_dummy_password(candidate_password: str) -> bool:
    try:
        return password_hasher.verify(_DUMMY_HASH, candidate_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def _is_safe_redirect_url(target: str | None) -> bool:
    if not target:
        return False
    parsed = urlsplit(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/")


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(
            url_for("admin.dashboard" if current_user.is_admin else "main.dashboard")
        )

    form = RegistrationForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        email = form.email.data.strip().lower()

        existing_username = User.query.filter(
            func.lower(User.username) == username.lower()
        ).first()
        existing_email = User.query.filter(
            func.lower(User.email) == email
        ).first()

        if existing_username:
            form.username.errors.append("This username is already registered.")
        if existing_email:
            form.email.errors.append("This email address is already registered.")

        if existing_username or existing_email:
            record_audit_event(
                event_type="user_registration_rejected",
                outcome="failure",
                target_identifier=username,
            )
            return render_template("auth/register.html", form=form), 400

        user = User(
            username=username,
            email=email,
            role=ROLE_USER,
            account_status=STATUS_ACTIVE,
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        record_audit_event(
            event_type="user_registered",
            outcome="success",
            actor_id=user.id,
            target_identifier=user.username,
        )
        flash("Account created successfully. Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(
            url_for("admin.dashboard" if current_user.is_admin else "main.dashboard")
        )

    form = LoginForm()
    if form.validate_on_submit():
        identifier = form.identifier.data.strip()
        candidate_password = form.password.data
        lowered = identifier.lower()

        user = User.query.filter(
            or_(
                func.lower(User.username) == lowered,
                func.lower(User.email) == lowered,
            )
        ).first()

        if user is None:
            _verify_dummy_password(candidate_password)
            record_audit_event(
                event_type="login_failed",
                outcome="failure",
                target_identifier=identifier[:80],
            )
            flash("Invalid username/email or password.", "danger")
            return render_template("auth/login.html", form=form), 401

        if not user.verify_password(candidate_password):
            record_audit_event(
                event_type="login_failed",
                outcome="failure",
                actor_id=user.id,
                target_identifier=user.username,
            )
            flash("Invalid username/email or password.", "danger")
            return render_template("auth/login.html", form=form), 401

        if not user.is_active:
            record_audit_event(
                event_type="login_blocked_suspended",
                outcome="denied",
                actor_id=user.id,
                target_identifier=user.username,
            )
            flash(
                "Your account is currently suspended. Please contact an administrator.",
                "danger",
            )
            return render_template("auth/login.html", form=form), 403

        next_url = request.args.get("next")
        session.clear()
        login_user(user, remember=False)
        session.permanent = True

        db.session.commit()

        record_audit_event(
            event_type="login_success",
            outcome="success",
            actor_id=user.id,
            target_identifier=user.username,
        )
        flash(f"Welcome back, {user.username}.", "success")

        if _is_safe_redirect_url(next_url):
            return redirect(next_url)
        return redirect(
            url_for("admin.dashboard" if user.is_admin else "main.dashboard")
        )

    return render_template("auth/login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    form = CSRFActionForm()
    if not form.validate_on_submit():
        flash("Invalid logout request.", "danger")
        return redirect(url_for("main.index"))

    actor_id = current_user.id
    username = current_user.username
    logout_user()
    session.clear()

    record_audit_event(
        event_type="logout",
        outcome="success",
        actor_id=actor_id,
        target_identifier=username,
    )
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/account")
@login_required
@active_user_required
def account():
    note_count = (
        0
        if current_user.is_admin
        else Note.query.filter_by(owner_id=current_user.id).count()
    )
    return render_template("auth/account.html", note_count=note_count)
