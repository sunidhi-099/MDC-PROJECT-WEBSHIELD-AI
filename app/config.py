"""Configuration. Secrets come ONLY from environment variables - nothing is hardcoded."""
import os
import secrets
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

BASE_DIR = Path(__file__).resolve().parents[1]


def _bool(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _db_url():
    url = os.environ.get("DATABASE_URL")
    if not url:
        inst = BASE_DIR / "instance"
        inst.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{inst / 'webshield.db'}"
    # Render/Heroku style URLs use the legacy scheme that SQLAlchemy 2 rejects
    return url.replace("postgres://", "postgresql://", 1) if url.startswith("postgres://") else url


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)  # dev: random per process (sessions reset on restart)
    SQLALCHEMY_DATABASE_URI = _db_url()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
    WTF_CSRF_TIME_LIMIT = 3600 * 8
    MAX_CONTENT_LENGTH = 1024 * 1024

    # --- scanner network policy ---------------------------------------------
    # Lab mode: allow localhost/private targets (Juice Shop, DVWA). FORCED OFF in production.
    ALLOW_PRIVATE_TARGETS = _bool("ALLOW_PRIVATE_TARGETS", False)
    # Documented-authorization (attestation) path for targets that cannot host a verification file.
    ALLOW_ATTESTATION = _bool("ALLOW_ATTESTATION", True)
    ALLOWED_PORTS = None  # None = any port (dev); production restricts below

    # --- hard server-side caps (user input is clamped to these) ---------------
    CAP_MAX_PAGES = 150
    CAP_MAX_DEPTH = 4
    CAP_MAX_REQUESTS = 1000
    CAP_MAX_DURATION = 900
    FLOOR_MIN_INTERVAL = 0.1
    CAP_TIMEOUT = 20
    MAX_CONCURRENT_SCANS_PER_USER = 2
    SCAN_WORKERS = int(os.environ.get("SCAN_WORKERS", "2"))
    RECOVER_STALE_SCANS = True

    API_RATE_LIMIT = (120, 60)    # requests / seconds per user
    AUTH_RATE_LIMIT = (10, 60)    # login/register attempts / seconds per IP
    TESTING = False


class DevelopmentConfig(Config):
    DEBUG = False  # never run the Werkzeug debugger against a security tool


class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    WTF_CSRF_ENABLED = False
    ALLOW_PRIVATE_TARGETS = False
    RECOVER_STALE_SCANS = False
    SCAN_WORKERS = 1
    AUTH_RATE_LIMIT = (1000, 60)
    API_RATE_LIMIT = (10000, 60)


class ProductionConfig(Config):
    SESSION_COOKIE_SECURE = True
    PREFERRED_URL_SCHEME = "https"
    ALLOW_PRIVATE_TARGETS = False          # cloud scanner must never reach internal networks
    ALLOWED_PORTS = (80, 443, 8080, 8443)  # blocks probing of SSH/DB ports through the scanner

    @classmethod
    def validate(cls):
        if not os.environ.get("SECRET_KEY"):
            raise RuntimeError("SECRET_KEY environment variable is required in production")


CONFIGS = {"development": DevelopmentConfig, "testing": TestingConfig, "production": ProductionConfig}
