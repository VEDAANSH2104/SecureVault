"""Flask application factory, extension wiring, error handlers, and CLI commands."""

import os
import re
import click
from flask import Flask, render_template
from sqlalchemy import func

from config import CONFIG_MAP, _env_bool, _normalize_database_url
from app.extensions import csrf, db, limiter, login_manager, migrate
from app.models.user import ROLE_ADMIN, STATUS_ACTIVE, User


USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+$")
UPPER_PATTERN = re.compile(r"[A-Z]")
LOWER_PATTERN = re.compile(r"[a-z]")
DIGIT_PATTERN = re.compile(r"[0-9]")
SPECIAL_PATTERN = re.compile(r"[!@#$%^&*()\-_=+\[\]{}|;:,.<>?/\\~`]")


def create_app(config_name: str = "development", config_overrides: dict | None = None) -> Flask:
    """Create and configure the SecureVault Flask application instance."""
    app = Flask(__name__)
    config_cls = CONFIG_MAP.get(config_name, CONFIG_MAP["default"])
    app.config.from_object(config_cls)

    if os.environ.get("DATABASE_URL"):
        app.config["SQLALCHEMY_DATABASE_URI"] = _normalize_database_url(
            os.environ.get("DATABASE_URL")
        )
    if os.environ.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
    if os.environ.get("RATELIMIT_STORAGE_URI"):
        app.config["RATELIMIT_STORAGE_URI"] = os.environ.get("RATELIMIT_STORAGE_URI")
    if "SESSION_COOKIE_SECURE" in os.environ and config_name != "production":
        secure = _env_bool("SESSION_COOKIE_SECURE", False)
        app.config["SESSION_COOKIE_SECURE"] = secure
        app.config["REMEMBER_COOKIE_SECURE"] = secure

    if config_overrides:
        app.config.update(config_overrides)

    config_cls.init_app(app)

    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    from app.routes.main import main_bp

    app.register_blueprint(main_bp)

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(429)
    def rate_limited(_error):
        return render_template("errors/429.html"), 429

    @app.errorhandler(500)
    def internal_error(_error):
        db.session.rollback()
        return render_template("errors/500.html"), 500

    @app.cli.command("init-db")
    def init_db_command():
        """Initialize database tables using SQLAlchemy metadata."""
        db.create_all()
        click.echo("Database tables initialized successfully.")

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
        """Create an administrator account securely from the CLI."""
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
        click.echo(f"Administrator account '{admin.username}' created successfully.")

    return app
