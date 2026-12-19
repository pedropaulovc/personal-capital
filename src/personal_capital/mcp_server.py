"""MCP server entrypoint for personal_capital. Expanded with full read/write tools in M6."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.routes import ROUTE_CATALOG

if TYPE_CHECKING:
    from mcp.server import MCPServer


def _load_mcp_server_class() -> Any:
    try:
        from mcp.server import MCPServer
    except ImportError as exc:
        raise EmpowerConfigurationError(
            "Optional MCP dependency is not installed. Run `uv sync --extra mcp`."
        ) from exc
    return MCPServer


def create_mcp_server() -> MCPServer:
    """Create the personal_capital MCPServer instance."""
    mcp_cls = _load_mcp_server_class()
    server: MCPServer = mcp_cls("personal-capital")

    @server.tool()
    def list_cataloged_routes(domain: str = "") -> list[dict[str, str]]:
        """List cataloged Empower Personal Dashboard RPC routes and their safety classifications."""
        return [
            {
                "path": spec.path,
                "domain": spec.domain,
                "action": spec.action,
                "safety": spec.safety.value,
            }
            for spec in ROUTE_CATALOG.values()
            if not domain or spec.domain == domain
        ]

    return server


def main() -> None:
    create_mcp_server().run()


if __name__ == "__main__":
    main()
