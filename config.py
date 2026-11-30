"""Application configuration classes for SecureVault."""

from datetime import timedelta
import os
import secrets
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


def _env_bool(name: str, default: bool = False) -> bool:
    """Parse a boolean environment variable safely."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _normalize_database_url(url: str | None) -> str:
    """Return a SQLAlchemy-compatible database URL, defaulting to local SQLite."""
    if not url:
        instance_dir = BASE_DIR / "instance"
        instance_dir.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{(instance_dir / 'securevault.db').as_posix()}"
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+psycopg://", 1)
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg://", 1)
    return url


class Config:
    """Base configuration shared across environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    SQLALCHEMY_DATABASE_URI = _normalize_database_url(os.environ.get("DATABASE_URL"))
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    SESSION_COOKIE_NAME = "securevault_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    MAX_CONTENT_LENGTH = 1 * 1024 * 1024

    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    RATELIMIT_DEFAULT = "200 per hour"

    ENABLE_HSTS = _env_bool("ENABLE_HSTS", False)
    HSTS_MAX_AGE = 31536000

    VAULT_ENCRYPTION_KEY = os.environ.get("VAULT_ENCRYPTION_KEY", "").strip()
    ALLOW_DEV_VAULT_KEY = False

    @staticmethod
    def init_app(app) -> None:
        """Hook for environment-specific initialization."""


class DevelopmentConfig(Config):
    """Local development configuration."""

    DEBUG = True
    ALLOW_DEV_VAULT_KEY = True


class ProductionConfig(Config):
    """Hardened production configuration."""

    DEBUG = False
    ALLOW_DEV_VAULT_KEY = False
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True
    ENABLE_HSTS = True

    @staticmethod
    def init_app(app) -> None:
        """Validate mandatory secrets in production."""
        if not os.environ.get("SECRET_KEY"):
            raise RuntimeError("SECRET_KEY environment variable must be set in production.")
        if not os.environ.get("VAULT_ENCRYPTION_KEY"):
            raise RuntimeError(
                "VAULT_ENCRYPTION_KEY environment variable must be set in production."
            )


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
