"""Single-secret admin authentication, rate limiting, and redacted API errors."""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import threading
import time
from collections import deque

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from config import Settings, get_settings

SESSION_COOKIE_NAME = "burner_admin_session"
_SESSION_PURPOSE = b"burner-key-admin-session-v2"
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

router = APIRouter(prefix="/admin/auth", tags=["admin-auth"])


class APIError(Exception):
    """Application error serialized into the standard redacted JSON error body."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers


def error_payload(code: str, message: str) -> dict[str, dict[str, str]]:
    """Build standard redacted error JSON body."""
    return {"error": {"code": code, "message": message}}


def _secrets_match(candidate: str, expected: str) -> bool:
    """Constant-time comparison that also accepts non-ASCII input."""
    return secrets.compare_digest(
        candidate.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass")
    )


def _sign_session(admin_secret: str, payload: str) -> str:
    message = _SESSION_PURPOSE + b"." + payload.encode("utf-8", "surrogatepass")
    return hmac.new(admin_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def create_session_token(admin_secret: str, ttl_seconds: int) -> str:
    """Return a signed `<expires>.<nonce>.<signature>` session token."""
    payload = f"{int(time.time()) + ttl_seconds}.{secrets.token_urlsafe(16)}"
    return f"{payload}.{_sign_session(admin_secret, payload)}"


def verify_session_token(token: str, admin_secret: str) -> bool:
    """Check the signature first, then the expiry."""
    payload, _, signature = token.rpartition(".")
    if not payload or not _secrets_match(signature, _sign_session(admin_secret, payload)):
        return False
    return time.time() < int(payload.split(".", 1)[0])


class LoginRateLimiter:
    """In-memory per-IP sliding window rate limiter for admin login attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 60) -> None:
        self.max_attempts = max(1, max_attempts)
        self.window_seconds = max(1, window_seconds)
        self._attempts: dict[str, deque[float]] = {}
        self._lock = threading.Lock()  # sync routes and dependencies run in a thread pool

    def _prune_ip(self, client_ip: str, now: float) -> deque[float]:
        bucket = self._attempts.get(client_ip)
        if bucket is None:
            return deque()
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if not bucket:
            self._attempts.pop(client_ip, None)
        return bucket

    def _prune_stale_keys(self, now: float) -> None:
        if len(self._attempts) <= 1024:
            return
        cutoff = now - self.window_seconds
        stale = [ip for ip, q in self._attempts.items() if not q or q[-1] <= cutoff]
        for ip in stale:
            self._attempts.pop(ip, None)

    def is_limited(self, client_ip: str) -> int | None:
        """Return Retry-After seconds if IP is over limit, else None."""
        now = time.monotonic()
        bucket = self._prune_ip(client_ip, now)
        if len(bucket) < self.max_attempts:
            return None
        retry_after = math.ceil((bucket[0] + self.window_seconds) - now)
        return max(1, retry_after)

    def record_failure(self, client_ip: str) -> None:
        """Record a failed login attempt for client_ip."""
        now = time.monotonic()
        self._prune_stale_keys(now)
        bucket = self._prune_ip(client_ip, now)
        bucket.append(now)
        self._attempts[client_ip] = bucket

    def reset(self, client_ip: str) -> None:
        """Clear failed attempts for client_ip after successful login."""
        self._attempts.pop(client_ip, None)

    def register_attempt(self, client_ip: str, success: bool) -> int | None:
        """Atomically check the limit and record the outcome of one credential check.

        Returns Retry-After seconds when the IP is blocked (even if success is True).
        """
        with self._lock:
            retry_after = self.is_limited(client_ip)
            if retry_after is None:
                if success:
                    self.reset(client_ip)
                else:
                    self.record_failure(client_ip)
            return retry_after

    def clear(self) -> None:
        """Reset all tracked IP buckets."""
        self._attempts.clear()


def _get_request_settings(request: Request) -> Settings:
    return getattr(request.app.state, "settings", None) or get_settings()


def _get_rate_limiter(request: Request) -> LoginRateLimiter:
    limiter = getattr(request.app.state, "login_rate_limiter", None)
    if limiter is None:
        settings = _get_request_settings(request)
        limiter = LoginRateLimiter(
            max_attempts=settings.login_rate_limit_max,
            window_seconds=settings.login_rate_limit_window_seconds,
        )
        request.app.state.login_rate_limiter = limiter
    return limiter


def _extract_bearer_token(request: Request) -> str | None:
    auth = request.headers.get("authorization")
    if not auth:
        return None
    parts = auth.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def _check_credential(request: Request, matches: bool) -> None:
    """Apply the shared failed-attempt limit to a secret check (login and Bearer)."""
    client_ip = request.client.host if request.client else "unknown"
    retry_after = _get_rate_limiter(request).register_attempt(client_ip, matches)
    if retry_after is not None:
        raise APIError(
            429,
            "rate_limit_exceeded",
            "Too many login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )
    if not matches:
        raise APIError(401, "authentication_error", "Invalid credentials.")


def _check_csrf_origin(request: Request, settings: Settings) -> None:
    if request.method.upper() not in _MUTATING_METHODS:
        return
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if not origin:
        return
    request_origin = f"{request.url.scheme}://{request.url.netloc}".rstrip("/")
    if origin != request_origin and origin not in settings.cors_origins:
        raise APIError(403, "forbidden", "Cross-origin request denied.")


def require_admin(request: Request) -> str:
    """FastAPI dependency protecting all /admin/* routes with Bearer or HttpOnly cookie."""
    settings = _get_request_settings(request)

    bearer = _extract_bearer_token(request)
    if bearer is not None:
        _check_credential(request, _secrets_match(bearer, settings.admin_secret))
        return "admin"

    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        if verify_session_token(cookie_token, settings.admin_secret):
            _check_csrf_origin(request, settings)
            return "admin"
        raise APIError(401, "authentication_error", "Invalid or expired session.")

    raise APIError(401, "authentication_error", "Authentication required.")


class LoginRequest(BaseModel):
    secret: str = Field(..., min_length=1, max_length=512)


@router.post("/login")
def admin_login(payload: LoginRequest, request: Request, response: Response) -> dict[str, bool]:
    """Authenticate admin with BURNER_ADMIN_SECRET and set HttpOnly session cookie."""
    settings = _get_request_settings(request)
    _check_credential(request, _secrets_match(payload.secret, settings.admin_secret))

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=create_session_token(settings.admin_secret, settings.session_ttl_seconds),
        max_age=settings.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )
    return {"authenticated": True}


@router.post("/logout", dependencies=[Depends(require_admin)])
def admin_logout(request: Request, response: Response) -> dict[str, bool]:
    """Clear admin session cookie."""
    settings = _get_request_settings(request)
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )
    return {"authenticated": False}


@router.get("/me", dependencies=[Depends(require_admin)])
def admin_me() -> dict[str, object]:
    """Verify current admin session."""
    return {"authenticated": True, "role": "admin"}
