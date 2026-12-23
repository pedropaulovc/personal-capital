# MCP server

`personal-capital-mcp` exposes Empower Personal Dashboard operations using the Model Context Protocol, over stdio or a Tailscale Funnel URL.

## Install and run

```powershell
uv pip install "personal-capital-py[mcp]"
personal-capital-mcp --mutation-policy dry_run
```

Over stdio, the server caps mutations at `dry_run` by default. Pass `--mutation-policy live_write` explicitly to allow dashboard writes. `FORBIDDEN_MONEY_MOVEMENT` routes remain blocked regardless of the configured policy.

## Remote clients over Tailscale

Clients that connect from the cloud, such as claude.ai custom connectors, cannot launch a stdio server. Publish it over HTTPS instead:

```powershell
personal-capital-mcp --transport tailscale
```

This needs the [Tailscale](https://tailscale.com/download) CLI connected to a tailnet with MagicDNS, HTTPS certificates, and [Funnel](https://tailscale.com/kb/1223/funnel) enabled. The command prints the connector URL (`https://<machine>.<tailnet>.ts.net/mcp`) and the path of the token file. Configure the client to send that token as `Authorization: Bearer <token>`.

!!! warning
    Funnel makes the server reachable from the public internet. Anyone with the token can read your financial data and change your dashboard while the command is running.

- Dashboard writes are live (`live_write`) by default. Pass `--mutation-policy read_only` or `dry_run` to restrict them. Money movement stays blocked.
- The token is generated on first run in `~/.personal-capital/mcp_token` and reused. To rotate it, delete the file and restart.
- `discover_spa_routes` is not available, because it reads local file paths chosen by the client.
- The URL works only while the command is running.
- The server identifies itself as "Personal Capital", but claude.ai names custom connectors after the URL. Set the name yourself when you add the connector.

## Logs and telemetry

The server logs every tool call to stderr, with its arguments redacted and shortened:

```text
2026-12-23 09:14:02,120 INFO personal_capital.mcp_server: tool list_accounts started args={}
2026-12-23 09:14:06,481 INFO personal_capital.mcp_server: tool list_accounts ok in 4361 ms accounts=12
```

See [Telemetry](telemetry.md) to export traces, metrics, and logs.

## What it exposes

The server registers 34 tools covering accounts, holdings, quotes, performance, histories, transactions (including splits and recurring entries), categories, tags, cashflow, budgets, planners, profile, and route catalog inspection.

Each tool is annotated as read-only or destructive, so clients can group them and set approvals separately. Every tool that accepts `execution_mode` counts as destructive, including `call_cataloged_rpc`.

Credential-bearing authentication routes are excluded from MCP tool dispatch.
