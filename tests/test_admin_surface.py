"""Guards for the admin attack surface: route auth, CORS, bind address, secrets."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from config import ConfigError, Settings, load_settings
from main import create_app

SECRET = "super-secret-admin-passphrase"
PUBLIC_ADMIN_PATHS = {"/admin/auth/login"}


def _app(tmp_path: Path, secret: str = SECRET):
    return create_app(
        Settings(
            admin_secret=secret,
            encryption_key=Fernet.generate_key().decode(),
            db_path=tmp_path / "surface.db",
            cors_origins=("http://127.0.0.1:8000",),
        )
    )


def test_every_admin_route_requires_auth(tmp_path: Path) -> None:
    """Enumerates the schema, so a new unprotected /admin route fails here."""
    app = _app(tmp_path)
    routes = [
        (method.upper(), path.replace("{master_id}", "1").replace("{key_id}", "1"))
        for path, operations in app.openapi()["paths"].items()
        if path.startswith("/admin") and path not in PUBLIC_ADMIN_PATHS
        for method in operations
    ]
    assert len(routes) >= 11
    with TestClient(app) as client:
        for method, path in routes:
            assert client.request(method, path).status_code == 401, (method, path)


def test_cors_allows_only_configured_origins(tmp_path: Path) -> None:
    preflight = {"Access-Control-Request-Method": "GET"}
    with TestClient(_app(tmp_path)) as client:
        bad = client.options(
            "/admin/keys", headers={"Origin": "https://evil.example", **preflight}
        )
        good = client.options(
            "/admin/keys", headers={"Origin": "http://127.0.0.1:8000", **preflight}
        )
    assert "access-control-allow-origin" not in bad.headers
    assert good.headers["access-control-allow-origin"] == "http://127.0.0.1:8000"
    assert good.headers["access-control-allow-credentials"] == "true"


def test_cookie_write_from_foreign_origin_is_rejected(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path)) as client:
        assert client.post("/admin/auth/login", json={"secret": SECRET}).status_code == 200
        res = client.post(
            "/admin/keys", json={"name": "x"}, headers={"Origin": "https://evil.example"}
        )
        assert res.status_code == 403
        assert client.get("/admin/keys").json() == []


def test_defaults_bind_to_loopback_and_reject_placeholder_secret() -> None:
    env = {
        "BURNER_ADMIN_SECRET": "a-real-secret",
        "BURNER_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    }
    assert load_settings(env).host == "127.0.0.1"
    env["BURNER_ADMIN_SECRET"] = "change-me-to-a-long-random-secret"
    with pytest.raises(ConfigError, match="placeholder"):
        load_settings(env)


def test_startup_spawns_no_subprocess(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the server must not start external processes (SSH tunnel)")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    with TestClient(_app(tmp_path)) as client:
        assert client.get("/health").status_code == 200


def test_non_ascii_credentials_are_rejected_not_crashing(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path)) as client:
        assert client.post("/admin/auth/login", json={"secret": "şifre"}).status_code == 401
        res = client.get("/admin/keys", headers={"Authorization": b"Bearer \xfe"})
        assert res.status_code == 401


def test_non_ascii_admin_secret_can_log_in(tmp_path: Path) -> None:
    secret = "çok-gizli-şifre"
    with TestClient(_app(tmp_path, secret)) as client:
        assert client.post("/admin/auth/login", json={"secret": secret}).status_code == 200
        assert client.get("/admin/auth/me").status_code == 200
