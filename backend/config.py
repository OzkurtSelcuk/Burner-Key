"""Fail-fast environment configuration for Burner Key."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off", ""}
# Published in .env.example, so anyone can guess it.
_PLACEHOLDER_ADMIN_SECRET = "change-me-to-a-long-random-secret"
_DEFAULT_SESSION_TTL_SECONDS = 12 * 60 * 60
_MAX_SESSION_TTL_SECONDS = 30 * 24 * 60 * 60


class ConfigError(ValueError):
    """Raised when required configuration is missing or invalid."""


@dataclass(frozen=True, slots=True)
class Settings:
    """Validated runtime settings for Burner Key."""

    admin_secret: str
    encryption_key: str
    db_path: Path
    host: str = "127.0.0.1"
    port: int = 8000
    cors_origins: tuple[str, ...] = ()
    public_url: str = "http://127.0.0.1:8000"
    enable_mock_vault: bool = False
    mock_upstream_url: str = "http://127.0.0.1:8001"
    cookie_secure: bool = False
    login_rate_limit_max: int = 5
    login_rate_limit_window_seconds: int = 60
    session_ttl_seconds: int = _DEFAULT_SESSION_TTL_SECONDS

    @property
    def fernet(self) -> Fernet:
        """Return a Fernet instance backed by the validated encryption key."""
        return Fernet(self.encryption_key.encode("utf-8"))


def load_dotenv_files() -> None:
    """Load optional .env files from repo root and backend directory."""
    load_dotenv(ROOT_DIR / ".env", override=False)
    load_dotenv(BACKEND_DIR / ".env", override=False)


def _parse_bool(raw: str | None, default: bool, name: str) -> bool:
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned in _TRUE_VALUES:
        return True
    if cleaned in _FALSE_VALUES:
        return False
    raise ConfigError(f"{name} must be a boolean value (true/false).")


def _parse_port(raw: str | None) -> int:
    cleaned = (raw or "8000").strip()
    try:
        port = int(cleaned)
    except ValueError as exc:
        raise ConfigError(f"BURNER_PORT must be an integer between 1 and 65535, got {cleaned!r}.") from exc
    if not (1 <= port <= 65535):
        raise ConfigError(f"BURNER_PORT must be between 1 and 65535, got {port}.")
    return port


def _parse_session_ttl(raw: str | None) -> int:
    cleaned = (raw or "").strip()
    if not cleaned:
        return _DEFAULT_SESSION_TTL_SECONDS
    try:
        ttl = int(cleaned)
    except ValueError as exc:
        raise ConfigError("BURNER_SESSION_TTL_SECONDS must be an integer.") from exc
    if not (1 <= ttl <= _MAX_SESSION_TTL_SECONDS):
        raise ConfigError(
            f"BURNER_SESSION_TTL_SECONDS must be between 1 and {_MAX_SESSION_TTL_SECONDS}."
        )
    return ttl


def _parse_cors_origins(raw: str | None, port: int) -> tuple[str, ...]:
    if raw is None or not raw.strip():
        return (
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
            "http://127.0.0.1:5173",
            "http://localhost:5173",
        )
    origins = tuple(item.strip().rstrip("/") for item in raw.split(",") if item.strip())
    if not origins:
        raise ConfigError("BURNER_CORS_ORIGINS cannot be empty when specified.")
    if any("*" in origin for origin in origins):
        raise ConfigError("Wildcard '*' is forbidden in BURNER_CORS_ORIGINS.")
    return origins


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Validate and build Settings from environment variables (fail-fast)."""
    source = os.environ if env is None else env

    admin_secret = (source.get("BURNER_ADMIN_SECRET") or "").strip()
    if not admin_secret:
        raise ConfigError("BURNER_ADMIN_SECRET is required and cannot be empty.")
    if admin_secret == _PLACEHOLDER_ADMIN_SECRET:
        raise ConfigError("BURNER_ADMIN_SECRET is still the .env.example placeholder; change it.")

    encryption_key = (source.get("BURNER_ENCRYPTION_KEY") or "").strip()
    if not encryption_key:
        raise ConfigError(
            "BURNER_ENCRYPTION_KEY is required. Generate one with: "
            'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
        )
    try:
        Fernet(encryption_key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise ConfigError(
            "BURNER_ENCRYPTION_KEY must be a valid URL-safe base64 32-byte Fernet key."
        ) from exc

    host = (source.get("BURNER_HOST") or "127.0.0.1").strip() or "127.0.0.1"
    port = _parse_port(source.get("BURNER_PORT"))

    raw_db_path = (source.get("BURNER_DB_PATH") or "burner_keys.db").strip() or "burner_keys.db"
    db_path = Path(raw_db_path)
    if not db_path.is_absolute():
        db_path = BACKEND_DIR / db_path

    cors_origins = _parse_cors_origins(source.get("BURNER_CORS_ORIGINS"), port)
    public_url = (source.get("BURNER_PUBLIC_URL") or f"http://{host}:{port}").strip().rstrip("/")
    enable_mock_vault = _parse_bool(
        source.get("BURNER_ENABLE_MOCK_VAULT"), False, "BURNER_ENABLE_MOCK_VAULT"
    )
    mock_upstream_url = (
        (source.get("BURNER_MOCK_UPSTREAM_URL") or "http://127.0.0.1:8001").strip().rstrip("/")
    )
    cookie_secure = _parse_bool(
        source.get("BURNER_COOKIE_SECURE"),
        public_url.startswith("https://"),
        "BURNER_COOKIE_SECURE",
    )

    return Settings(
        admin_secret=admin_secret,
        encryption_key=encryption_key,
        db_path=db_path,
        host=host,
        port=port,
        cors_origins=cors_origins,
        public_url=public_url,
        enable_mock_vault=enable_mock_vault,
        mock_upstream_url=mock_upstream_url,
        cookie_secure=cookie_secure,
        session_ttl_seconds=_parse_session_ttl(source.get("BURNER_SESSION_TTL_SECONDS")),
    )


_active_settings: Settings | None = None


def set_settings(settings: Settings | None) -> None:
    """Set or clear the active process Settings instance."""
    global _active_settings
    _active_settings = settings


def get_settings() -> Settings:
    """Return active Settings, loading from os.environ if not yet initialized."""
    global _active_settings
    if _active_settings is None:
        _active_settings = load_settings()
    return _active_settings
