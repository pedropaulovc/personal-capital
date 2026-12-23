"""Tailscale transport: remote auth boundary, token file, and Funnel lifecycle."""

from __future__ import annotations

import signal
import socket
import subprocess
import sys
import threading
from typing import TYPE_CHECKING, Any

import pytest
from starlette.testclient import TestClient

from personal_capital import mcp_tailscale
from personal_capital.enums import McpTransport, MutationPolicy
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.mcp_server import (
    build_mcp_arg_parser,
    create_mcp_server,
    resolve_mcp_cli_policy,
)

if TYPE_CHECKING:
    from pathlib import Path

HOST = "box.example.ts.net"
TOKEN = "t" * 40
LIST_TOOLS: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}


def _post(client: TestClient, headers: dict[str, str]) -> Any:
    accept = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
    }
    return client.post("/mcp", json=LIST_TOOLS, headers=accept | headers)


def test_remote_app_requires_token_and_host_and_hides_local_tools(tmp_path: Path) -> None:
    server = create_mcp_server(
        max_mutation_policy=MutationPolicy.READ_ONLY,
        session_path=tmp_path / "session.json",
        circuit_state_path=tmp_path / "cb.json",
    )
    app: Any = mcp_tailscale.build_remote_app(server, hostname=HOST, token=TOKEN)
    good = {"Authorization": f"Bearer {TOKEN}"}
    with TestClient(app, base_url=f"https://{HOST}") as client:
        assert _post(client, {}).status_code == 401
        assert _post(client, {"Authorization": f"Bearer {TOKEN}x"}).status_code == 401
        assert _post(client, good | {"Host": "evil.example"}).status_code == 421
        assert _post(client, good | {"Host": f"{HOST}:443"}).status_code == 200
        listed = _post(client, good)
        lowercase = _post(client, {"Authorization": f"bearer {TOKEN}"})
    assert lowercase.status_code == 200
    assert listed.status_code == 200
    assert "get_session_status" in listed.text
    assert "discover_spa_routes" not in listed.text


def test_token_is_stable_and_weak_files_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "state" / "mcp_token"
    token = mcp_tailscale.load_or_create_token(path)
    assert len(token) >= 32
    assert mcp_tailscale.load_or_create_token(path) == token
    for weak in ("\n", "a" + " " * 40 + "b", "a" * 20 + "\n" + "b" * 20):
        path.write_text(weak, encoding="utf-8")
        with pytest.raises(EmpowerConfigurationError, match="at least 32"):
            mcp_tailscale.load_or_create_token(path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_group_readable_token_file_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "mcp_token"
    path.write_text(TOKEN, encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(EmpowerConfigurationError, match="chmod 600"):
        mcp_tailscale.load_or_create_token(path)


def test_default_policy_depends_on_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EMPOWER_MCP_MUTATION_POLICY", raising=False)
    parser = build_mcp_arg_parser()
    assert parser.parse_args([]).transport == "stdio"
    assert resolve_mcp_cli_policy(parser, None) == MutationPolicy.DRY_RUN
    remote = McpTransport.TAILSCALE
    assert resolve_mcp_cli_policy(parser, None, remote) == MutationPolicy.LIVE_WRITE
    assert resolve_mcp_cli_policy(parser, "read_only", remote) == MutationPolicy.READ_ONLY


@pytest.mark.parametrize(
    ("stdout", "message"),
    [
        ("", "status` failed"),
        ('{"BackendState": "Stopped"}', "not connected"),
        ('{"BackendState": "Running", "Self": {"DNSName": "."}}', "MagicDNS"),
    ],
)
def test_unusable_tailscale_status_is_reported(
    monkeypatch: pytest.MonkeyPatch, stdout: str, message: str
) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess([], 1, stdout=stdout, stderr="")

    monkeypatch.setattr(mcp_tailscale.subprocess, "run", fake_run)
    with pytest.raises(EmpowerConfigurationError, match=message):
        mcp_tailscale.tailscale_hostname("tailscale")


def _run_with_fake_funnel(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, funnel: Any) -> None:
    def fake_hostname(_executable: str) -> str:
        return HOST

    monkeypatch.setattr(mcp_tailscale, "find_tailscale", lambda: "tailscale")
    monkeypatch.setattr(mcp_tailscale, "tailscale_hostname", fake_hostname)
    monkeypatch.setattr(mcp_tailscale.subprocess, "Popen", funnel)
    server = create_mcp_server(
        session_path=tmp_path / "session.json", circuit_state_path=tmp_path / "cb.json"
    )
    mcp_tailscale.run_over_tailscale(server, token_path=tmp_path / "mcp_token")


def test_server_stops_when_funnel_exits(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real_popen = subprocess.Popen

    def failing_funnel(_command: list[str]) -> subprocess.Popen[bytes]:
        return real_popen([sys.executable, "-c", "raise SystemExit(3)"])

    with pytest.raises(EmpowerConfigurationError, match="exited with code 3"):
        _run_with_fake_funnel(monkeypatch, tmp_path, failing_funnel)


def test_interrupt_stops_funnel_while_port_is_still_held(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    port_states: list[str] = []

    class FakeFunnel:
        """Stands in for a running Funnel and probes the port when it is terminated."""

        def __init__(self, command: list[str]) -> None:
            self.port = int(command[-1])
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
        _run_with_fake_funnel(monkeypatch, tmp_path, FakeFunnel)
    assert port_states == ["held"]
