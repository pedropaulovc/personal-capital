# MCP server

`personal-capital-mcp` exposes Empower Personal Dashboard operations over stdio using the Model Context Protocol.

## Install and run

```powershell
uv pip install "personal-capital-py[mcp]"
personal-capital-mcp --mutation-policy dry_run
```

The server caps mutations at `dry_run` by default. Pass `--mutation-policy live_write` explicitly to allow dashboard writes. `FORBIDDEN_MONEY_MOVEMENT` routes remain blocked regardless of the configured policy.

## What it exposes

The server registers 34 tools covering accounts, holdings, quotes, performance, histories, transactions (including splits and recurring entries), categories, tags, cashflow, budgets, planners, profile, and route catalog inspection.

Credential-bearing authentication routes are excluded from MCP tool dispatch.
