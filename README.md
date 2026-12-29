# personal-capital

Synchronous Python library (`import personal_capital`), CLI (`pc`), offline SPA route scanner, and policy-gated MCP server (`personal-capital-mcp`) for Empower Personal Dashboard (`https://ira.empower-retirement.com/dashboard/`, backed by `https://pc-api.empower-retirement.com/api/`).

Documentation: [personal-capital.readthedocs.io](https://personal-capital.readthedocs.io/)

> **Unofficial client.** This project has no affiliation with Empower. Automated requests can trigger Cloudflare bot challenges or account lockouts. By default, the client uses browser-first session bootstrap, Chrome TLS and HTTP/2 impersonation (`curl_cffi`), human-paced jitter (2.5 to 6.0 seconds spacing, 12 requests per minute cap), and a persistent `0600` circuit breaker that stops traffic on HTTP `403`, HTTP `429`, `cf-mitigated: challenge`, or unexpected HTML responses.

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

## Session bootstrap

Save an authenticated session once to `~/.personal-capital/session.json` (`0600` permissions, RFC 6265 cookie domains and paths, rotated `csrf`, `lastServerChangeId`, and a per-install `device_fingerprint`):

```powershell
# Interactive headed Chromium login (complete login and MFA in the visible browser)
pc auth browser

# Import a DevTools "Copy as cURL" request from /dashboard/
pc auth import-curl --file snippet.curl --delete-source

# Import an exported HAR or Playwright storageState
pc auth import-har empower.har
pc auth import-playwright storage.json --csrf "<window.csrf>"

# Direct MYERIRA / legacy login using EMPOWER_USERNAME and EMPOWER_PASSWORD in .env
pc auth login

# Inspect cached session and circuit breaker (add --verify for one paced querySession check)
pc auth status
```

## Python usage

```python
from datetime import date
from decimal import Decimal
from personal_capital import EmpowerClient, MutationPolicy

# Read-only by default
with EmpowerClient.from_cached_session() as client:
    accounts = client.accounts.list_accounts()
    print(accounts.summary.networth)

    nw = client.histories.get_net_worth(date(2026, 1, 1), date(2026, 12, 19))
    holdings = client.investments.list_holdings()
    txns = client.transactions.list_transactions(date(2026, 12, 1), date(2026, 12, 19))

# Dry-run preview of a dashboard write (no network call sent)
with EmpowerClient.from_cached_session(mutation_policy=MutationPolicy.DRY_RUN) as client:
    receipt = client.tags.create_tag("tax-deductible")
    print(receipt.execution_status, receipt.redacted_request_payload)

# Opt-in live dashboard write (real-money transfers and trade execution remain blocked)
with EmpowerClient.from_cached_session(mutation_policy=MutationPolicy.LIVE_WRITE) as client:
    created = client.accounts.create_manual_account(
        name="Emergency Cash",
        account_type="CASH",
        balance=Decimal("10000.00"),
    )
```

## CLI (`pc`)

All commands emit deterministic JSON with exact `Decimal` strings:

```powershell
pc accounts list
pc holdings list --consolidation consolidated
pc histories net-worth --start 2026-01-01 --end 2026-12-19
pc histories balances --start 2026-12-01 --end 2026-12-19
pc transactions list --start 2026-12-01 --end 2026-12-19
pc transactions recurring
pc categories list
pc tags list
pc cashflow spending --start 2026-12-01 --end 2026-12-19
pc cashflow user-budget
pc cashflow category-budgets
pc planners plans
pc planners emergency-fund
pc planners debt-info --start 2026-01-01 --end 2026-12-31
pc profile me

# Mutations require --dry-run (preview) or --live-write (execute)
pc --dry-run tags create tax-2026
pc --live-write transactions update 9001 --category-id 14 --tag reimbursable
pc --live-write transactions split 9001 --item 25.00:14:Groceries --item 15.00:15:Household
pc --live-write transactions unsplit 9001

# Record PII-scrubbed VCR cassettes once, then replay offline
pc --record-cassettes ./cassettes accounts list
pc --replay-cassettes ./cassettes accounts list

# Offline static SPA JS/HAR bundle route discovery and catalog diff
pc discover-routes ./downloaded-spa-bundles/
pc routes --domain transactions
```

## Safety tiers and MCP server

Every route in `ROUTE_CATALOG` (311 routes) carries an `EndpointSafety` tier:

- `READ`: portfolio, history, transaction, planner, profile, and read-only transfer queries.
- `AUTH_FLOW`: `MYERIRA` MultiAuth and legacy `identifyUser` / MFA endpoints.
- `DASHBOARD_MUTATION`: blocked under `MutationPolicy.READ_ONLY`, simulated under `DRY_RUN`, and executed under `LIVE_WRITE`.
- `FORBIDDEN_MONEY_MOVEMENT`: money transfers (`submitTransfer`), microdeposits, trade or rebalance execution, and `deleteUser` stay blocked under every policy.

Run the MCP server over stdio (capped at `dry_run` by default unless `--mutation-policy live_write` is passed explicitly):

```powershell
personal-capital-mcp --mutation-policy dry_run
```

For cloud clients such as claude.ai connectors, `--transport cloudflare` publishes the server on your own domain with Cloudflare Tunnel, behind a Cloudflare Access sign-in, with live dashboard writes enabled by default. See [MCP server](https://github.com/pedropaulovc/personal-capital/blob/main/docs/mcp.md#remote-clients-over-cloudflare).

## License

MIT. See [LICENSE](https://github.com/pedropaulovc/personal-capital/blob/main/LICENSE) and [NOTICE.md](https://github.com/pedropaulovc/personal-capital/blob/main/NOTICE.md).
