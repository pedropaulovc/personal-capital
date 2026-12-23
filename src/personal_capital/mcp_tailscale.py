"""Serve the MCP server over authenticated streamable HTTP published by Tailscale Funnel."""

from __future__ import annotations

import hmac
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
from typing import TYPE_CHECKING, Any

from personal_capital._typing import is_str_dict
from personal_capital.circuit_breaker import write_private_atomic
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.session import DEFAULT_STATE_DIR, has_insecure_posix_permissions

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, MutableMapping
    from pathlib import Path

    from mcp.server import MCPServer

    type Message = MutableMapping[str, Any]
    type Receive = Callable[[], Awaitable[Message]]
    type Send = Callable[[Message], Awaitable[None]]
    type AsgiApp = Callable[[Message, Receive, Send], Awaitable[None]]

DEFAULT_TOKEN_PATH = DEFAULT_STATE_DIR / "mcp_token"
MCP_PATH = "/mcp"
_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9._~+/=-]{32,}")
_STOP_TIMEOUT_S = 5
_STATUS_TIMEOUT_S = 15

# Opens caller-chosen filesystem paths, which a remote client must never control.
_LOCAL_ONLY_TOOLS: tuple[str, ...] = ("discover_spa_routes",)


def load_or_create_token(path: Path) -> str:
    """Return the persisted bearer token, generating an owner-only file on first use."""
    if not path.exists():
        token = secrets.token_urlsafe(32)
        write_private_atomic(path, token)
        return token
    if has_insecure_posix_permissions(path):
        raise EmpowerConfigurationError(
            f"Refusing to load world/group-readable MCP token file {path}. Run `chmod 600 {path}`."
        )
    try:
        token = path.read_text(encoding="utf-8-sig").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise EmpowerConfigurationError(f"Cannot read MCP token file {path}: {exc}") from exc
    if _TOKEN_PATTERN.fullmatch(token) is None:
        raise EmpowerConfigurationError(
            f"MCP token file {path} must hold at least 32 bearer-token characters. "
            "Delete it to generate a new token."
        )
    return token


def build_remote_app(server: MCPServer[Any], *, hostname: str, token: str) -> AsgiApp:
    """Wrap `server` as an ASGI app that requires `token` and serves only `hostname`."""
    from mcp.server.transport_security import TransportSecuritySettings

    for tool_name in _LOCAL_ONLY_TOOLS:
        server.remove_tool(tool_name)
    inner: Any = server.streamable_http_app(
        streamable_http_path=MCP_PATH,
        stateless_http=True,
        transport_security=TransportSecuritySettings(allowed_hosts=[hostname, f"{hostname}:443"]),
    )
    expected = token.encode()

    async def app(scope: Message, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await inner(scope, receive, send)
            return
        if scope["type"] != "http":
            await send({"type": "websocket.close", "code": 1008})
            return
        header: bytes = dict(scope["headers"]).get(b"authorization", b"")
        scheme, _, supplied = header.partition(b" ")
        if scheme.lower() == b"bearer" and hmac.compare_digest(supplied.strip(), expected):
            await inner(scope, receive, send)
            return
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [(b"www-authenticate", b"Bearer"), (b"content-length", b"0")],
            }
        )
        await send({"type": "http.response.body", "body": b""})

    return app


def find_tailscale() -> str:
    """Locate the Tailscale CLI."""
    executable = shutil.which("tailscale")
    if executable is None:
        raise EmpowerConfigurationError(
            "`tailscale` was not found on PATH. Install it from https://tailscale.com/download."
        )
    return executable


def tailscale_hostname(executable: str) -> str:
    """Return this machine's public MagicDNS hostname from `tailscale status`."""
    try:
        result = subprocess.run(
            [executable, "status", "--json"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=_STATUS_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise EmpowerConfigurationError("`tailscale status` timed out.") from exc
    try:
        status: object = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise EmpowerConfigurationError(
            f"`tailscale status` failed: {result.stderr.strip() or 'no JSON output'}"
        ) from exc
    if not is_str_dict(status) or status.get("BackendState") != "Running":
        raise EmpowerConfigurationError("Tailscale is not connected. Run `tailscale up`.")
    node = status.get("Self")
    dns_name = node.get("DNSName") if is_str_dict(node) else None
    hostname = dns_name.strip().rstrip(".").lower() if isinstance(dns_name, str) else ""
    if not hostname:
        raise EmpowerConfigurationError("Tailscale MagicDNS must be enabled to use Funnel.")
    return hostname


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    process.terminate()
    try:
        process.wait(timeout=_STOP_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run_over_tailscale(server: MCPServer[Any], *, token_path: Path = DEFAULT_TOKEN_PATH) -> None:
    """Serve `server` on loopback and publish it with a foreground `tailscale funnel`.

    Blocks until interrupted. Funnel and the HTTP server stop together.
    """
    import uvicorn

    executable = find_tailscale()
    hostname = tailscale_hostname(executable)
    token = load_or_create_token(token_path)
    app: Any = build_remote_app(server, hostname=hostname, token=token)

    class FunnelServer(uvicorn.Server):
        """Runs Funnel only while the listening socket is held.

        Otherwise Funnel could expose whichever process takes the port next. Stopping it in
        `shutdown` also covers SIGTERM, which uvicorn re-raises before callers can clean up.
        """

        funnel: subprocess.Popen[bytes] | None = None
        funnel_exit: int | None = None

        async def startup(self, sockets: list[socket.socket] | None = None) -> None:
            await super().startup(sockets)
            self.funnel = subprocess.Popen([executable, "funnel", str(port)])
            threading.Thread(
                target=self._exit_with_funnel, args=(self.funnel,), daemon=True
            ).start()

        def _exit_with_funnel(self, funnel: subprocess.Popen[bytes]) -> None:
            funnel.wait()
            self.should_exit = True

        async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
            self.stop_funnel()
            await super().shutdown(sockets)

        def stop_funnel(self) -> None:
            if self.funnel is None:
                return
            self.funnel_exit = self.funnel.poll()
            _stop_process(self.funnel)
            self.funnel = None

    http_server = FunnelServer(
        uvicorn.Config(app, timeout_graceful_shutdown=_STOP_TIMEOUT_S),
    )
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port: int = listener.getsockname()[1]
        sys.stderr.write(
            f"MCP URL: https://{hostname}{MCP_PATH}\nBearer token file: {token_path}\n"
        )
        try:
            http_server.run(sockets=[listener])
        finally:
            http_server.stop_funnel()
    if http_server.funnel_exit is not None:
        raise EmpowerConfigurationError(
            f"`tailscale funnel` exited with code {http_server.funnel_exit}; "
            "the MCP server was stopped."
        )
