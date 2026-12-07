import os
import click
from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, logout_user
from flask_wtf.csrf import CSRFError
from sqlalchemy import func

from config import CONFIG_MAP, _env_bool, _normalize_database_url
from app.extensions import csrf, db, limiter, login_manager, migrate
from app.forms.auth_forms import (
    CSRFActionForm,
    DIGIT_PATTERN,
    LOWER_PATTERN,
    SPECIAL_PATTERN,
    UPPER_PATTERN,
    USERNAME_PATTERN,
)
from app.models.note import Note
from app.models.user import ROLE_ADMIN, STATUS_ACTIVE, User
from app.security.crypto import CIPHERTEXT_PREFIX, encrypt_note_body
from app.security.headers import apply_security_headers
from app.services.audit_service import record_audit_event


def create_app(config_name: str = "development", config_overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    config_cls = CONFIG_MAP.get(config_name, CONFIG_MAP["default"])
    app.config.from_object(config_cls)

    if os.environ.get("DATABASE_URL"):
        app.config["SQLALCHEMY_DATABASE_URI"] = _normalize_database_url(
            os.environ.get("DATABASE_URL")
        )
    if os.environ.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
    if "VAULT_ENCRYPTION_KEY" in os.environ:
        app.config["VAULT_ENCRYPTION_KEY"] = os.environ.get("VAULT_ENCRYPTION_KEY", "").strip()
    if os.environ.get("RATELIMIT_STORAGE_URI"):
        app.config["RATELIMIT_STORAGE_URI"] = os.environ.get("RATELIMIT_STORAGE_URI")
    if "SESSION_COOKIE_SECURE" in os.environ and config_name != "production":
        secure = _env_bool("SESSION_COOKIE_SECURE", False)
        app.config["SESSION_COOKIE_SECURE"] = secure
        app.config["REMEMBER_COOKIE_SECURE"] = secure
    if "ENABLE_HSTS" in os.environ and config_name != "production":
        app.config["ENABLE_HSTS"] = _env_bool("ENABLE_HSTS", False)

    if config_overrides:
        app.config.update(config_overrides)

    config_cls.init_app(app)

    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please sign in to access that page."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    from app.routes.admin import admin_bp
    from app.routes.auth import auth_bp
    from app.routes.main import main_bp
    from app.routes.notes import notes_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(notes_bp)
    app.register_blueprint(admin_bp)

    @app.context_processor
    def inject_global_forms():
        return {"logout_form": CSRFActionForm()}

    @app.before_request
    def enforce_active_session():
        user_id = session.get("_user_id")
        if user_id:
            try:
                user = db.session.get(User, int(user_id))
            except (TypeError, ValueError):
                user = None
            if user is not None and not user.is_active:
                record_audit_event(
                    event_type="suspended_session_revoked",
                    outcome="denied",
                    actor_id=user.id,
                    target_identifier=request.path,
                )
                logout_user()
                session.clear()
                flash(
                    "Your account has been suspended. Access has been revoked.",
                    "danger",
                )
                return redirect(url_for("auth.login"))
        return None

    @app.after_request
    def attach_security_headers(response):
        return apply_security_headers(response)

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(429)
    def rate_limited(_error):
        record_audit_event(
            event_type="rate_limit_triggered",
            outcome="denied",
            actor_id=current_user.id if current_user.is_authenticated else None,
            target_identifier=request.path,
        )
        flash(
            "Too many requests were received. Please wait a moment and try again.",
            "warning",
        )
        return render_template("errors/429.html"), 429

    @app.errorhandler(500)
    def internal_error(_error):
        db.session.rollback()
        return render_template("errors/500.html"), 500

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        record_audit_event(
            event_type="csrf_validation_failed",
            outcome="denied",
            actor_id=current_user.id if current_user.is_authenticated else None,
            target_identifier=request.path,
        )
        flash(
            f"Security validation failed ({error.description}). Please refresh and retry.",
            "danger",
        )
        return render_template("errors/403.html"), 403

    @app.cli.command("init-db")
    def init_db_command():
        db.create_all()
        click.echo("Database tables initialized successfully.")

    @app.cli.command("encrypt-notes")
    def encrypt_notes_command():
        migrated = 0
        for note in Note.query.all():
            if not (note.body or "").startswith(CIPHERTEXT_PREFIX):
                note.body = encrypt_note_body(note.body or "", note.owner_id)
                migrated += 1
        if migrated:
            db.session.commit()
        click.echo(f"Encrypted {migrated} plaintext note(s).")

    @app.cli.command("create-admin")
    @click.option("--username", prompt="Admin username", help="Administrator username.")
    @click.option("--email", prompt="Admin email", help="Administrator email address.")
    @click.option(
        "--password",
        prompt="Admin password",
        hide_input=True,
        confirmation_prompt=True,
        help="Administrator password (min 12 chars, mixed complexity).",
    )
    def create_admin_command(username: str, email: str, password: str):
        clean_user = username.strip()
        clean_email = email.strip().lower()

        if (
            len(clean_user) < 3
            or len(clean_user) > 40
            or not USERNAME_PATTERN.match(clean_user)
        ):
            raise click.ClickException(
                "Username must be 3-40 chars (letters, numbers, ., _, -)."
            )
        if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
            raise click.ClickException("Please provide a valid email address.")
        if (
            len(password) < 12
            or not UPPER_PATTERN.search(password)
            or not LOWER_PATTERN.search(password)
            or not DIGIT_PATTERN.search(password)
            or not SPECIAL_PATTERN.search(password)
        ):
            raise click.ClickException(
                "Password must be >= 12 chars and include upper, lower, digit, and special char."
            )

        existing = User.query.filter(
            (func.lower(User.username) == clean_user.lower())
            | (func.lower(User.email) == clean_email)
        ).first()
        if existing:
            raise click.ClickException(
                "A user with that username or email already exists."
            )

        admin = User(
            username=clean_user,
            email=clean_email,
            role=ROLE_ADMIN,
            account_status=STATUS_ACTIVE,
        )
        admin.set_password(password)
        db.session.add(admin)
        db.session.commit()

        record_audit_event(
            event_type="admin_created_cli",
            outcome="success",
            actor_id=admin.id,
            target_identifier=admin.username,
        )
        click.echo(f"Administrator account '{admin.username}' created successfully.")

    return app
