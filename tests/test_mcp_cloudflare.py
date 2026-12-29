"""Cloudflare transport: Access identity boundary, config file, and tunnel lifecycle."""

from __future__ import annotations

import json
import signal
import socket
import subprocess
import sys
import threading
import time
from http.client import IncompleteRead
from typing import TYPE_CHECKING, Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from starlette.testclient import TestClient

from personal_capital import mcp_cloudflare
from personal_capital.enums import McpTransport, MutationPolicy
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.mcp_server import (
    build_mcp_arg_parser,
    create_mcp_server,
    resolve_mcp_cli_policy,
)

if TYPE_CHECKING:
    from pathlib import Path

HOST = "mcp.example.com"
CONFIG: dict[str, str] = {
    "hostname": HOST,
    "tunnel_id": "00000000-0000-4000-8000-000000000000",
    "team_domain": "example.cloudflareaccess.com",
    "audience": "a" * 64,
    "email": "owner@example.com",
}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
LIST_TOOLS: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}


def _token(key: rsa.RSAPrivateKey = KEY, **overrides: object) -> str:
    claims: dict[str, object] = {
        "iss": f"https://{CONFIG['team_domain']}",
        "aud": [CONFIG["audience"]],
        "email": CONFIG["email"],
        "exp": int(time.time()) + 300,
    }
    kept = {name: value for name, value in (claims | overrides).items() if value is not None}
    return jwt.encode(kept, key, algorithm="RS256", headers={"kid": "k1"})


def _post(client: TestClient, token: str | None, **headers: str) -> Any:
    sent = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
    }
    if token is not None:
        sent["Cf-Access-Jwt-Assertion"] = token
    return client.post("/mcp", json=LIST_TOOLS, headers=sent | headers)


def _app(tmp_path: Path) -> Any:
    server = create_mcp_server(
        max_mutation_policy=MutationPolicy.READ_ONLY,
        session_path=tmp_path / "session.json",
        circuit_state_path=tmp_path / "cb.json",
    )
    return mcp_cloudflare.build_remote_app(server, mcp_cloudflare.CloudflareConfig(**CONFIG))


@pytest.fixture
def signing_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    public: dict[str, Any] = json.loads(RSAAlgorithm.to_jwk(KEY.public_key()))
    jwks = {"keys": [public | {"kid": "k1", "alg": "RS256", "use": "sig"}]}

    def fetch_data(_self: jwt.PyJWKClient) -> Any:
        return jwks

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fetch_data)


@pytest.mark.usefixtures("signing_keys")
def test_remote_app_serves_only_the_access_identity(tmp_path: Path) -> None:
    unsigned = jwt.encode({"email": CONFIG["email"]}, "", algorithm="none", headers={"kid": "k1"})
    unauthorized = {
        "missing": None,
        "garbage": "not-a-jwt",
        "unsigned": unsigned,
        "forged": _token(OTHER_KEY),
        "expired": _token(exp=int(time.time()) - 5),
        "no expiry": _token(exp=None),
        "wrong audience": _token(aud=["b" * 64]),
        "wrong issuer": _token(iss="https://evil.cloudflareaccess.com"),
    }
    with TestClient(_app(tmp_path), base_url=f"https://{HOST}") as client:
        statuses = {name: _post(client, token).status_code for name, token in unauthorized.items()}
        assert statuses == dict.fromkeys(unauthorized, 401)
        assert _post(client, _token(email="other@example.com")).status_code == 403
        assert _post(client, _token(email=None)).status_code == 403
        assert _post(client, _token(), Host="evil.example").status_code == 421
        twice = [("Cf-Access-Jwt-Assertion", _token())] * 2
        assert client.post("/mcp", json=LIST_TOOLS, headers=twice).status_code == 401
        assert _post(client, _token(email="Owner@Example.com")).status_code == 200
        listed = _post(client, _token())
    assert listed.status_code == 200
    assert "get_session_status" in listed.text
    assert "discover_spa_routes" not in listed.text


@pytest.mark.parametrize(
    "error",
    [
        jwt.PyJWKClientConnectionError("offline"),
        json.JSONDecodeError("html error page", "<html>", 0),
        IncompleteRead(b""),
        ConnectionResetError(),
    ],
)
def test_unreachable_signing_keys_are_not_reported_as_bad_credentials(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, error: Exception
) -> None:
    def fetch_data(_self: jwt.PyJWKClient) -> Any:
        raise error

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fetch_data)
    with TestClient(_app(tmp_path), base_url=f"https://{HOST}") as client:
        assert _post(client, _token()).status_code == 503


def _write_config(tmp_path: Path) -> Path:
    path = tmp_path / "cloudflare.json"
    path.write_text(json.dumps(CONFIG), encoding="utf-8")
    path.chmod(0o600)
    return path


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_config_that_others_can_edit_is_rejected(tmp_path: Path) -> None:
    path = _write_config(tmp_path)
    path.chmod(0o620)
    with pytest.raises(EmpowerConfigurationError, match="chmod 600"):
        mcp_cloudflare.load_cloudflare_config(path)


@pytest.mark.parametrize("name", list(CONFIG))
def test_incomplete_config_names_the_bad_field(tmp_path: Path, name: str) -> None:
    path = _write_config(tmp_path)
    assert mcp_cloudflare.load_cloudflare_config(path).hostname == HOST
    path.write_text(json.dumps(CONFIG | {name: ""}), encoding="utf-8")
    with pytest.raises(EmpowerConfigurationError, match=f"`{name}`"):
        mcp_cloudflare.load_cloudflare_config(path)


def test_unreadable_config_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "cloudflare.json"
    with pytest.raises(EmpowerConfigurationError, match="Cannot read"):
        mcp_cloudflare.load_cloudflare_config(path)
    path.write_text("{", encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(EmpowerConfigurationError, match="Cannot read"):
        mcp_cloudflare.load_cloudflare_config(path)


def test_default_policy_depends_on_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EMPOWER_MCP_MUTATION_POLICY", raising=False)
    parser = build_mcp_arg_parser()
    assert parser.parse_args([]).transport == "stdio"
    assert resolve_mcp_cli_policy(parser, None) == MutationPolicy.DRY_RUN
    remote = McpTransport.CLOUDFLARE
    assert resolve_mcp_cli_policy(parser, None, remote) == MutationPolicy.LIVE_WRITE
    assert resolve_mcp_cli_policy(parser, "read_only", remote) == MutationPolicy.READ_ONLY


def _run_with_fake_tunnel(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tunnel: Any) -> None:
    monkeypatch.setattr(mcp_cloudflare, "find_cloudflared", lambda: "cloudflared")
    monkeypatch.setattr(mcp_cloudflare.subprocess, "Popen", tunnel)
    config_path = _write_config(tmp_path)
    server = create_mcp_server(
        session_path=tmp_path / "session.json", circuit_state_path=tmp_path / "cb.json"
    )
    mcp_cloudflare.run_over_cloudflare(server, config_path=config_path)


def test_server_stops_when_tunnel_exits(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real_popen = subprocess.Popen

    def failing_tunnel(_command: list[str]) -> subprocess.Popen[bytes]:
        return real_popen([sys.executable, "-c", "raise SystemExit(3)"])

    with pytest.raises(EmpowerConfigurationError, match="exited with code 3"):
        _run_with_fake_tunnel(monkeypatch, tmp_path, failing_tunnel)


def test_interrupt_stops_tunnel_while_port_is_still_held(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    port_states: list[str] = []

    class FakeTunnel:
        """Stands in for a running tunnel and probes the port when it is terminated."""

        def __init__(self, command: list[str]) -> None:
            url = command[command.index("--url") + 1]
            self.port = int(url.rpartition(":")[2])
            self.stopped = threading.Event()
            threading.Timer(0.2, signal.raise_signal, [signal.SIGINT]).start()

        def poll(self) -> int | None:
            return 0 if self.stopped.is_set() else None

        def wait(self, timeout: float | None = None) -> int:
            self.stopped.wait(timeout)
            return 0

        def terminate(self) -> None:
            with socket.socket() as probe:
                refused = probe.connect_ex(("127.0.0.1", self.port))
            port_states.append("released" if refused else "held")
            self.stopped.set()

    with pytest.raises(KeyboardInterrupt):
        _run_with_fake_tunnel(monkeypatch, tmp_path, FakeTunnel)
    assert port_states == ["held"]
