"""Serve the MCP server over authenticated streamable HTTP published by Tailscale Funnel."""

from __future__ import annotations

import hmac
import json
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
from personal_capital.session import DEFAULT_STATE_DIR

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
_MIN_TOKEN_LENGTH = 32

# Opens caller-chosen filesystem paths, which a remote client must never control.
_LOCAL_ONLY_TOOLS: tuple[str, ...] = ("discover_spa_routes",)


def load_or_create_token(path: Path) -> str:
    """Return the persisted bearer token, generating an owner-only file on first use."""
    if not path.exists():
        token = secrets.token_urlsafe(32)
        write_private_atomic(path, token)
        return token
    token = path.read_text(encoding="utf-8-sig").strip()
    if len(token) < _MIN_TOKEN_LENGTH or not token.isascii():
        raise EmpowerConfigurationError(
            f"MCP token file {path} must hold at least {_MIN_TOKEN_LENGTH} ASCII characters. "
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
        transport_security=TransportSecuritySettings(allowed_hosts=[hostname]),
    )
    expected = f"Bearer {token}".encode()

    async def app(scope: Message, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await inner(scope, receive, send)
            return
        supplied: bytes = dict(scope["headers"]).get(b"authorization", b"")
        if scope["type"] == "http" and hmac.compare_digest(supplied, expected):
            await inner(scope, receive, send)
            return
        if scope["type"] != "http":
            await send({"type": "websocket.close", "code": 1008})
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
    result = subprocess.run(
        [executable, "status", "--json"],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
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
    if not isinstance(dns_name, str) or not dns_name:
        raise EmpowerConfigurationError("Tailscale MagicDNS must be enabled to use Funnel.")
    return dns_name.rstrip(".").lower()


def run_over_tailscale(server: MCPServer[Any], *, token_path: Path = DEFAULT_TOKEN_PATH) -> None:
    """Serve `server` on loopback and publish it with a foreground `tailscale funnel`.

    Blocks until interrupted. Funnel and the HTTP server stop together.
    """
    import uvicorn

    executable = find_tailscale()
    hostname = tailscale_hostname(executable)
    token = load_or_create_token(token_path)
    app: Any = build_remote_app(server, hostname=hostname, token=token)
    http_server = uvicorn.Server(uvicorn.Config(app))

    # Bind before publishing so Funnel can never expose another process's port.
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port: int = listener.getsockname()[1]
        sys.stderr.write(
            f"MCP URL: https://{hostname}{MCP_PATH}\nBearer token file: {token_path}\n"
        )
        funnel = subprocess.Popen([executable, "funnel", str(port)])

        def stop_with_funnel() -> None:
            funnel.wait()
            http_server.should_exit = True

        threading.Thread(target=stop_with_funnel, daemon=True).start()
        try:
            http_server.run(sockets=[listener])
            funnel_exit = funnel.poll()
        finally:
            funnel.terminate()
            funnel.wait()
    if funnel_exit is not None:
        raise EmpowerConfigurationError(
            f"`tailscale funnel` exited with code {funnel_exit}; the MCP server was stopped."
        )
