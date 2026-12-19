"""MCP server entrypoint for personal_capital. Expanded with full read/write tools in M6."""

from __future__ import annotations

from mcp.server import MCPServer

from personal_capital.routes import ROUTE_CATALOG


def create_mcp_server() -> MCPServer:
    """Create the personal_capital MCPServer instance."""
    server = MCPServer("personal-capital")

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
