"""FastAPI entrypoint for Burner Key reverse proxy and admin control panel."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from auth import APIError, LoginRateLimiter, error_payload
from auth import router as auth_router
from config import Settings, load_dotenv_files, load_settings, set_settings
from keys import init_db
from keys import router as admin_router
from proxy import router as proxy_router

APP_VERSION = "0.1.0"
BACKEND_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BACKEND_DIR.parent / "frontend"

_STATUS_CODE_MAP = {
    400: "bad_request",
    401: "authentication_error",
    402: "budget_exceeded",
    403: "forbidden",
    404: "not_found",
    409: "conflict",
    422: "validation_error",
    429: "rate_limit_exceeded",
}


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(APIError)
    async def api_error_handler(_request: Request, exc: APIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=error_payload(exc.code, exc.message),
            headers=exc.headers,
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        code = _STATUS_CODE_MAP.get(exc.status_code, "api_error")
        message = (
            "Internal server error."
            if exc.status_code >= 500
            else str(exc.detail or "Request failed.")
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=error_payload(code, message),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content=error_payload("validation_error", "Invalid request payload."),
        )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the Burner Key FastAPI application."""
    resolved = settings or load_settings()
    set_settings(resolved)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        set_settings(resolved)
        init_db()
        yield

    app = FastAPI(
        title="Burner Key",
        version=APP_VERSION,
        lifespan=lifespan,
    )
    app.state.settings = resolved
    app.state.login_rate_limiter = LoginRateLimiter(
        max_attempts=resolved.login_rate_limit_max,
        window_seconds=resolved.login_rate_limit_window_seconds,
    )

    _register_exception_handlers(app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(resolved.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "Anthropic-Version"],
    )

    app.include_router(proxy_router)
    app.include_router(auth_router)
    app.include_router(admin_router)

    @app.get("/health", tags=["system"])
    def health_check() -> dict[str, str]:
        """Return minimal service health without leaking internal configuration."""
        return {"status": "ok", "version": APP_VERSION}

    if FRONTEND_DIR.exists():
        app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")

    return app


_default_app: FastAPI | None = None


def __getattr__(name: str) -> Any:
    global _default_app
    if name == "app":
        if _default_app is None:
            load_dotenv_files()
            _default_app = create_app()
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    import uvicorn

    load_dotenv_files()
    runtime_settings = load_settings()
    uvicorn.run(
        create_app(runtime_settings),
        host=runtime_settings.host,
        port=runtime_settings.port,
        reload=False,
    )
