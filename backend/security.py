"""Shared security helpers: burner key hashing and redacted error responses."""

from __future__ import annotations

import hashlib
import re
import secrets

from fastapi.responses import JSONResponse

from auth import error_payload

BURNER_KEY_PREFIX = "bk_live_"

_URL_PATTERN = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s'\"<>]+", re.IGNORECASE)
_SECRET_PATTERN = re.compile(
    r"(?:\bBearer\s+[A-Za-z0-9._~+/=-]+"
    r"|\b(?:sk-|gsk_|AIza|brk_live_|bk_live_)[A-Za-z0-9_-]{6,})"
)


def hash_burner_key(raw_key: str) -> str:
    """SHA-256 hex digest. Unsalted is enough for long random keys, and allows lookup by hash."""
    return hashlib.sha256(raw_key.encode("utf-8", "surrogatepass")).hexdigest()


def verify_burner_key_hash(raw_key: str, expected_hash: str) -> bool:
    """Constant-time check of a raw key against a stored hex digest."""
    return secrets.compare_digest(
        hash_burner_key(raw_key).encode("ascii"),
        expected_hash.encode("utf-8", "surrogatepass"),
    )


def generate_burner_key() -> tuple[str, str, str]:
    """Return (raw_key, key_hash, masked_preview). Never store raw_key."""
    body = secrets.token_urlsafe(24)
    raw_key = f"{BURNER_KEY_PREFIX}{body}"
    preview = f"{BURNER_KEY_PREFIX}{body[:4]}...{body[-4:]}"
    return raw_key, hash_burner_key(raw_key), preview


def redact_message(message: str) -> str:
    """Best-effort removal of URLs and recognizable keys from a client-facing message.

    It does not catch bare hostnames or unknown key formats, so do not pass exception text.
    """
    return _SECRET_PATTERN.sub("[redacted]", _URL_PATTERN.sub("[redacted-url]", message))


def error_response(
    status_code: int, code: str, message: str, request_id: str | None = None
) -> JSONResponse:
    """Standard {"error": {...}} response with the message redacted."""
    content = error_payload(code, redact_message(message))
    if request_id is not None:
        content["error"]["request_id"] = request_id
    return JSONResponse(status_code=status_code, content=content)
