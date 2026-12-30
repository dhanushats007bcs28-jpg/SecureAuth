import os
import secrets
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))


def _get_bool(env_var: str, default: bool = False) -> bool:
    val = os.environ.get(env_var)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class BaseConfig:
    """Base configuration shared across environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY") or secrets.token_hex(32)

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'secureauth.db')}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Bcrypt work factor
    BCRYPT_LOG_ROUNDS = int(os.environ.get("BCRYPT_LOG_ROUNDS", "12"))

    # JWT configuration: accept both HttpOnly cookies (web UI) and Bearer headers (API)
    JWT_TOKEN_LOCATION = ["cookies", "headers"]
    JWT_ACCESS_COOKIE_NAME = "secureauth_access_token"
    JWT_ACCESS_COOKIE_PATH = "/"
    JWT_COOKIE_SECURE = _get_bool("JWT_COOKIE_SECURE", False)
    JWT_COOKIE_SAMESITE = os.environ.get("JWT_COOKIE_SAMESITE", "Lax")
    JWT_COOKIE_CSRF_PROTECT = False  # Handled globally by Flask-WTF CSRFProtect for state-changing requests
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(
        minutes=int(os.environ.get("JWT_ACCESS_TOKEN_EXPIRES_MINUTES", "30"))
    )

    # Session cookie hardening (used for CSRF token & flash messages)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _get_bool("JWT_COOKIE_SECURE", False)

    # CSRF Protection (Flask-WTF)
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Rate Limiting
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    RATELIMIT_DEFAULT = "200 per hour"

    # Security: hide Flask version / detailed errors
    PROPAGATE_EXCEPTIONS = False
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MB request payload limit


class DevelopmentConfig(BaseConfig):
    DEBUG = _get_bool("FLASK_DEBUG", False)
    JWT_COOKIE_SECURE = False
    SESSION_COOKIE_SECURE = False


class ProductionConfig(BaseConfig):
    DEBUG = False
    JWT_COOKIE_SECURE = True
    SESSION_COOKIE_SECURE = True
    BCRYPT_LOG_ROUNDS = int(os.environ.get("BCRYPT_LOG_ROUNDS", "12"))


class TestingConfig(BaseConfig):
    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    BCRYPT_LOG_ROUNDS = 4  # Fast hashing in automated test suite only
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = "memory://"
    JWT_COOKIE_SECURE = False
    SESSION_COOKIE_SECURE = False
    SECRET_KEY = "test-secret-key-not-for-production-use-only"
    JWT_SECRET_KEY = "test-jwt-secret-key-not-for-production-use-only"


config_map = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
    "default": DevelopmentConfig,
}
