# personal-capital

`personal-capital` is a synchronous Python library (`import personal_capital`), CLI (`pc`), offline SPA route scanner, and policy-gated MCP server (`personal-capital-mcp`) for Empower Personal Dashboard (`https://ira.empower-retirement.com/dashboard/`, backed by `https://pc-api.empower-retirement.com/api/`).

!!! warning "Unofficial client"
    This project has no affiliation with Empower. Automated requests can trigger Cloudflare bot challenges or account lockouts. By default, the client uses browser-first session bootstrap, Chrome TLS and HTTP/2 impersonation via `curl_cffi`, human-paced request jitter (2.5 to 6.0 seconds spacing, 12 requests per minute cap), and a persistent `0600` circuit breaker that halts traffic on HTTP `403`, HTTP `429`, `cf-mitigated: challenge`, or unexpected HTML responses.

## Install

Requires Python 3.12 or newer.

```powershell
uv pip install personal-capital-py
```

Optional extras install browser bootstrap, MCP server support, or OpenTelemetry SDK integration:

```powershell
uv pip install "personal-capital-py[browser]"
uv pip install "personal-capital-py[mcp]"
uv pip install "personal-capital-py[otel]"
```

From a local checkout:

```powershell
uv sync --all-extras
uv run pytest
```

## Quick start

Save a session once (for example via headed Chromium login with the `[browser]` extra and Chromium installed, or `pc auth import-curl` with no extra dependencies):

```powershell
pc auth browser
```

Then read accounts, net worth history, holdings, and transactions from Python:

```python
from datetime import date
from personal_capital import EmpowerClient

with EmpowerClient.from_cached_session() as client:
    accounts = client.accounts.list_accounts()
    print(accounts.summary.networth)

    nw = client.histories.get_net_worth(date(2026, 1, 1), date(2026, 12, 19))
    holdings = client.investments.list_holdings()
    txns = client.transactions.list_transactions(date(2026, 12, 1), date(2026, 12, 19))
```

## What the package includes

- `EmpowerClient` with typed read and dashboard-write services for accounts, holdings, histories, transactions (including splits and recurring entries), categories, tags, cashflow, budgets, planners, and profile data.
- `pc` CLI emitting deterministic JSON with exact `Decimal` strings.
- `personal-capital-mcp` server over stdio (capped at `dry_run` by default) or Cloudflare Tunnel (`live_write` by default).
- Offline static SPA route discovery (`pc discover-routes`) over a 311-route catalog (`ROUTE_CATALOG`).
- PII-scrubbed cassette recording and offline replay (`CassetteStore` and `ReplayTransport`).
