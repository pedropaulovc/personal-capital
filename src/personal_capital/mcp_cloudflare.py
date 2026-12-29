"""Serve the MCP server over streamable HTTP behind Cloudflare Tunnel and Access."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass, fields
from http import HTTPStatus
from http.client import HTTPException
from typing import TYPE_CHECKING, Any

from personal_capital._typing import is_str_dict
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

logger = logging.getLogger(__name__)

DEFAULT_CLOUDFLARE_CONFIG_PATH = DEFAULT_STATE_DIR / "cloudflare.json"
MCP_PATH = "/mcp"
_ACCESS_JWT_HEADER = b"cf-access-jwt-assertion"
_STOP_TIMEOUT_S = 5
_CERTS_TIMEOUT_S = 10

# Opens caller-chosen filesystem paths, which a remote client must never control.
_LOCAL_ONLY_TOOLS: tuple[str, ...] = ("discover_spa_routes",)

_CONFIG_PATTERNS: dict[str, re.Pattern[str]] = {
    "hostname": re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+"),
    "tunnel_id": re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"),
    "team_domain": re.compile(r"[a-z0-9-]+\.cloudflareaccess\.com"),
    "audience": re.compile(r"[0-9a-f]{64}"),
    "email": re.compile(r"[^@\s]+@[^@\s]+"),
}


@dataclass(frozen=True, slots=True)
class CloudflareConfig:
    """Identifiers of the tunnel and of the Access application that guards it."""

    hostname: str
    tunnel_id: str
    team_domain: str
    audience: str
    email: str


def load_cloudflare_config(path: Path) -> CloudflareConfig:
    """Read and validate the JSON file that describes the tunnel and Access application."""
    try:
        insecure = has_insecure_posix_permissions(path)
        raw: object = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise EmpowerConfigurationError(f"Cannot read Cloudflare config {path}: {exc}") from exc
    # Whoever can edit this file decides who may sign in.
    if insecure:
        raise EmpowerConfigurationError(
            f"Refusing to load group- or world-accessible Cloudflare config {path}. "
            f"Run `chmod 600 {path}`."
        )
    if not is_str_dict(raw):
        raise EmpowerConfigurationError(f"Cloudflare config {path} must be a JSON object.")
    values: dict[str, str] = {}
    for field in fields(CloudflareConfig):
        value = raw.get(field.name)
        if not isinstance(value, str) or not _CONFIG_PATTERNS[field.name].fullmatch(value):
            raise EmpowerConfigurationError(
                f"Cloudflare config {path} has a missing or invalid `{field.name}`."
            )
        values[field.name] = value
    return CloudflareConfig(**values)


def build_access_check(config: CloudflareConfig) -> Callable[[str], HTTPStatus]:
    """Return a blocking check that maps an Access JWT to the HTTP status it earns."""
    import jwt

    issuer = f"https://{config.team_domain}"
    # Cloudflare rejects urllib's default user agent.
    keys = jwt.PyJWKClient(
        f"{issuer}/cdn-cgi/access/certs",
        headers={"User-Agent": "personal-capital-mcp"},
        timeout=_CERTS_TIMEOUT_S,
    )

    def check(token: str) -> HTTPStatus:
        try:
            key = keys.get_signing_key_from_jwt(token).key
        # PyJWKClient lets malformed and truncated responses escape unwrapped.
        except (
            jwt.PyJWKClientConnectionError,
            jwt.PyJWKSetError,
            HTTPException,
            OSError,
            ValueError,
        ) as exc:
            logger.error("cannot fetch Cloudflare Access signing keys: %s", exc)
            return HTTPStatus.SERVICE_UNAVAILABLE
        except jwt.PyJWTError as exc:
            logger.warning("rejected Access token: %s", type(exc).__name__)
            return HTTPStatus.UNAUTHORIZED
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=config.audience,
                issuer=issuer,
                options={"require": ["exp", "aud", "iss"]},
            )
        except jwt.PyJWTError as exc:
            logger.warning("rejected Access token: %s", type(exc).__name__)
            return HTTPStatus.UNAUTHORIZED
        email = claims.get("email")
        if not isinstance(email, str) or email.casefold() != config.email.casefold():
            logger.warning("rejected Access token: identity is not the configured email")
            return HTTPStatus.FORBIDDEN
        return HTTPStatus.OK

    return check


def build_remote_app(server: MCPServer[Any], config: CloudflareConfig) -> AsgiApp:
    """Wrap `server` as an ASGI app that serves only the configured Access identity."""
    import anyio.to_thread
    from mcp.server.transport_security import TransportSecuritySettings

    for tool_name in _LOCAL_ONLY_TOOLS:
        server.remove_tool(tool_name)
    inner: Any = server.streamable_http_app(
        streamable_http_path=MCP_PATH,
        stateless_http=True,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[config.hostname, f"{config.hostname}:443"]
        ),
    )
    check = build_access_check(config)

    async def app(scope: Message, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await inner(scope, receive, send)
            return
        if scope["type"] != "http":
            await send({"type": "websocket.close", "code": 1008})
            return
        tokens: list[bytes] = [v for k, v in scope["headers"] if k == _ACCESS_JWT_HEADER]
        status = HTTPStatus.UNAUTHORIZED
        if len(tokens) == 1:
            # Fetching rotated signing keys blocks, so keep it off the event loop.
            status = await anyio.to_thread.run_sync(check, tokens[0].decode("latin-1"))
        if status == HTTPStatus.OK:
            await inner(scope, receive, send)
            return
        headers = [(b"content-length", b"0")]
        if status == HTTPStatus.UNAUTHORIZED:
            headers.append((b"www-authenticate", b"Bearer"))
        await send(
            {"type": "http.response.start", "status": status.value, "headers": headers},
        )
        await send({"type": "http.response.body", "body": b""})

    return app


def find_cloudflared() -> str:
    """Locate the cloudflared executable."""
    executable = shutil.which("cloudflared")
    if executable is None:
        raise EmpowerConfigurationError(
            "`cloudflared` was not found on PATH. Install it from "
            "https://developers.cloudflare.com/tunnel/downloads/."
        )
    return executable


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    process.terminate()
    try:
        process.wait(timeout=_STOP_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run_over_cloudflare(
    server: MCPServer[Any], *, config_path: Path = DEFAULT_CLOUDFLARE_CONFIG_PATH
) -> None:
    """Serve `server` on loopback and publish it with a foreground `cloudflared`.

    Blocks until interrupted. The tunnel and the HTTP server stop together.
    """
    import anyio.to_thread
    import uvicorn

    executable = find_cloudflared()
    config = load_cloudflare_config(config_path)
    app: Any = build_remote_app(server, config)

    class TunnelServer(uvicorn.Server):
        """Runs cloudflared only while the listening socket is held.

        Otherwise the tunnel could expose whichever process takes the port next. Stopping it in
        `shutdown` also covers SIGTERM, which uvicorn re-raises before callers can clean up.
        """

        tunnel: subprocess.Popen[bytes] | None = None
        tunnel_exit: int | None = None

        async def main_loop(self) -> None:
            # uvicorn gets here only after startup succeeds, and always calls `shutdown` after.
            self.tunnel = subprocess.Popen(
                [
                    executable,
                    "tunnel",
                    # The user's config.yml may describe another tunnel, and overrides --url.
                    "--config",
                    os.devnull,
                    # An auto-update would exit cloudflared, and the server with it.
                    "--no-autoupdate",
                    "--grace-period",
                    f"{_STOP_TIMEOUT_S - 1}s",
                    "run",
                    "--url",
                    f"http://127.0.0.1:{port}",
                    config.tunnel_id,
                ]
            )
            threading.Thread(
                target=self._exit_with_tunnel, args=(self.tunnel,), daemon=True
            ).start()
            await super().main_loop()

        def _exit_with_tunnel(self, tunnel: subprocess.Popen[bytes]) -> None:
            tunnel.wait()
            self.should_exit = True

        async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
            # cloudflared drains open requests first, which needs the event loop running.
            await anyio.to_thread.run_sync(self.stop_tunnel)
            await super().shutdown(sockets)

        def stop_tunnel(self) -> None:
            if self.tunnel is None:
                return
            self.tunnel_exit = self.tunnel.poll()
            _stop_process(self.tunnel)
            self.tunnel = None

    http_server = TunnelServer(
        uvicorn.Config(app, timeout_graceful_shutdown=_STOP_TIMEOUT_S),
    )
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port: int = listener.getsockname()[1]
        sys.stderr.write(f"MCP URL: https://{config.hostname}{MCP_PATH}\n")
        try:
            http_server.run(sockets=[listener])
        finally:
            http_server.stop_tunnel()
    if http_server.tunnel_exit is not None:
        raise EmpowerConfigurationError(
            f"`cloudflared` exited with code {http_server.tunnel_exit}; the MCP server was stopped."
        )
