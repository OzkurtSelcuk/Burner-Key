"""Tests for PR #1 foundation: fail-fast config, /health, admin auth, and mock proxy flow."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from config import ConfigError, Settings, load_settings
from keys import get_db
from main import create_app


def _make_settings(
    tmp_path: Path,
    *,
    enable_mock_vault: bool = False,
    admin_secret: str = "super-secret-admin-passphrase",
    login_rate_limit_max: int = 3,
) -> Settings:
    return Settings(
        admin_secret=admin_secret,
        encryption_key=Fernet.generate_key().decode("utf-8"),
        db_path=tmp_path / "test_burner.db",
        host="127.0.0.1",
        port=8000,
        cors_origins=("http://127.0.0.1:8000", "http://localhost:8000"),
        public_url="http://127.0.0.1:8000",
        enable_mock_vault=enable_mock_vault,
        mock_upstream_url="http://127.0.0.1:8001",
        cookie_secure=False,
        login_rate_limit_max=login_rate_limit_max,
        login_rate_limit_window_seconds=60,
    )


def test_health_does_not_leak_internal_info(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body == {"status": "ok", "version": "0.1.0"}
    assert "upstream_base_url" not in body
    assert "public_url" not in body


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("GET", "/admin/auth/me", None),
        ("POST", "/admin/auth/logout", None),
        ("GET", "/admin/providers", None),
        ("GET", "/admin/models", None),
        ("GET", "/admin/master-keys", None),
        ("POST", "/admin/master-keys", {"name": "x", "provider": "openai", "api_key": "sk-test-123"}),
        ("DELETE", "/admin/master-keys/1", None),
        ("GET", "/admin/keys", None),
        ("POST", "/admin/keys", {"name": "k1"}),
        ("POST", "/admin/keys/1/revoke", None),
        ("GET", "/admin/logs", None),
    ],
)
def test_admin_endpoints_require_auth(
    tmp_path: Path, method: str, path: str, payload: dict[str, object] | None
) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        res = client.request(method, path, json=payload)
        assert res.status_code == 401
        data = res.json()
        assert data["error"]["code"] == "authentication_error"
        assert settings.admin_secret not in res.text

        bad_bearer = client.request(
            method,
            path,
            json=payload,
            headers={"Authorization": "Bearer wrong-secret"},
        )
        assert bad_bearer.status_code == 401
        assert bad_bearer.json()["error"]["code"] == "authentication_error"


def test_login_admin_logout_flow(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        login_res = client.post("/admin/auth/login", json={"secret": settings.admin_secret})
        assert login_res.status_code == 200
        assert login_res.json() == {"authenticated": True}
        set_cookie = login_res.headers.get("set-cookie", "")
        assert "burner_admin_session=" in set_cookie
        assert "httponly" in set_cookie.lower()
        assert "samesite=lax" in set_cookie.lower()

        me_res = client.get("/admin/auth/me")
        assert me_res.status_code == 200
        assert me_res.json() == {"authenticated": True, "role": "admin"}

        keys_res = client.get("/admin/keys")
        assert keys_res.status_code == 200

        logout_res = client.post("/admin/auth/logout")
        assert logout_res.status_code == 200
        assert logout_res.json() == {"authenticated": False}

        assert client.get("/admin/auth/me").status_code == 401
        assert client.get("/admin/keys").status_code == 401


def test_bearer_auth_and_login_rate_limit(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, login_rate_limit_max=2)
    app = create_app(settings)
    with TestClient(app) as client:
        ok = client.get(
            "/admin/keys",
            headers={"Authorization": f"Bearer {settings.admin_secret}"},
        )
        assert ok.status_code == 200

        assert client.post("/admin/auth/login", json={"secret": "bad-1"}).status_code == 401
        assert client.post("/admin/auth/login", json={"secret": "bad-2"}).status_code == 401

        limited = client.post("/admin/auth/login", json={"secret": settings.admin_secret})
        assert limited.status_code == 429
        assert limited.json()["error"]["code"] == "rate_limit_exceeded"
        assert int(limited.headers["retry-after"]) >= 1


def test_config_fail_fast_and_mock_vault_gate(tmp_path: Path) -> None:
    valid_fernet = Fernet.generate_key().decode("utf-8")

    with pytest.raises(ConfigError, match="BURNER_ADMIN_SECRET"):
        load_settings({"BURNER_ENCRYPTION_KEY": valid_fernet})

    with pytest.raises(ConfigError, match="BURNER_ENCRYPTION_KEY"):
        load_settings({"BURNER_ADMIN_SECRET": "secret"})

    with pytest.raises(ConfigError, match="Fernet"):
        load_settings({"BURNER_ADMIN_SECRET": "secret", "BURNER_ENCRYPTION_KEY": "not-a-fernet-key"})

    with pytest.raises(ConfigError, match="Wildcard"):
        load_settings(
            {
                "BURNER_ADMIN_SECRET": "secret",
                "BURNER_ENCRYPTION_KEY": valid_fernet,
                "BURNER_CORS_ORIGINS": "*",
            }
        )

    no_mock_app = create_app(_make_settings(tmp_path / "no_mock", enable_mock_vault=False))
    with TestClient(no_mock_app), get_db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM master_keys").fetchone()[0] == 0

    with_mock_app = create_app(_make_settings(tmp_path / "with_mock", enable_mock_vault=True))
    with TestClient(with_mock_app), get_db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM master_keys").fetchone()[0] == 1


def test_existing_proxy_mock_flow_intact(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, enable_mock_vault=True)
    app = create_app(settings)
    auth_headers = {"Authorization": f"Bearer {settings.admin_secret}"}

    mock_upstream_response = httpx.Response(
        status_code=200,
        content=json.dumps(
            {
                "id": "chatcmpl-test-1",
                "object": "chat.completion",
                "created": 1700000000,
                "model": "gpt-4o-mini",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "ok"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 50,
                    "total_tokens": 150,
                },
            }
        ).encode("utf-8"),
        headers={"content-type": "application/json"},
    )

    with TestClient(app) as client:
        created = client.post(
            "/admin/keys",
            headers=auth_headers,
            json={
                "name": "smoke-key",
                "budget_limit_usd": 0.50,
                "ttl_minutes": 15,
                "allowed_models": ["gpt-4o-mini"],
            },
        )
        assert created.status_code == 201
        raw_key = created.json()["api_key"]

        models_res = client.get("/v1/models", headers={"Authorization": f"Bearer {raw_key}"})
        assert models_res.status_code == 200
        assert [m["id"] for m in models_res.json()["data"]] == ["gpt-4o-mini"]

        with patch("proxy.httpx.AsyncClient.post", new=AsyncMock(return_value=mock_upstream_response)):
            chat_res = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {raw_key}"},
                json={
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
        assert chat_res.status_code == 200
        assert chat_res.json()["choices"][0]["message"]["content"] == "ok"

        keys_res = client.get("/admin/keys", headers=auth_headers)
        assert keys_res.status_code == 200
        assert keys_res.json()[0]["request_count"] == 1
        assert keys_res.json()[0]["spent_usd"] > 0

        logs_res = client.get("/admin/logs", headers=auth_headers)
        assert logs_res.status_code == 200
        assert logs_res.json()[0]["status_code"] == 200
