# personal-capital

Synchronous Python library (`import personal_capital`), CLI (`pc`), offline SPA route scanner, and policy-gated MCP server (`personal-capital-mcp`) for **Empower Personal Dashboard** (`https://ira.empower-retirement.com/dashboard/` backed by `https://pc-api.empower-retirement.com/api/`).

> **Unofficial client.** Not affiliated with or endorsed by Empower. Automated requests against Empower can trigger Cloudflare bot challenges or account lockouts. This library defaults to browser-first session bootstrap, Chrome TLS/HTTP2 impersonation (`curl_cffi`), human-paced jitter (`2.5–6.0s` spacing, 12 req/min cap), and a persistent `0600` circuit breaker that stops traffic on HTTP `403`, HTTP `429`, `cf-mitigated: challenge`, or unexpected HTML responses.

## Install

```powershell
uv sync --all-extras
uv run pytest
```

## Session Bootstrap

Save an authenticated session once to `~/.personal-capital/session.json` (`0600` permissions, RFC 6265 cookie domains/paths, rotated `csrf`, `lastServerChangeId`, and a per-install `device_fingerprint`):

```powershell
# Option 1: Interactive headed Chromium login (user completes login/MFA in visible browser)
uv run pc auth browser

# Option 2: Import a DevTools "Copy as cURL" request from /dashboard/
uv run pc auth import-curl --file snippet.curl --delete-source

# Option 3: Import from an exported HAR or Playwright storageState
uv run pc auth import-har empower.har
uv run pc auth import-playwright storage.json --csrf "<window.csrf>"

# Option 4: Direct MYERIRA / legacy login from EMPOWER_USERNAME & EMPOWER_PASSWORD in .env
uv run pc auth login

# Inspect cached session & circuit breaker (add --verify for one paced querySession check)
uv run pc auth status
```

## Python Usage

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
uv run pc accounts list
uv run pc holdings list --consolidation consolidated
uv run pc histories net-worth --start 2026-01-01 --end 2026-12-19
uv run pc histories balances --start 2026-12-01 --end 2026-12-19
uv run pc transactions list --start 2026-12-01 --end 2026-12-19
uv run pc transactions recurring
uv run pc categories list
uv run pc tags list
uv run pc cashflow spending --start 2026-12-01 --end 2026-12-19
uv run pc cashflow user-budget
uv run pc cashflow category-budgets
uv run pc planners plans
uv run pc planners emergency-fund
uv run pc planners debt-info --start 2026-01-01 --end 2026-12-31
uv run pc profile me

# Mutations require --dry-run (preview) or --live-write (execute)
uv run pc --dry-run tags create tax-2026
uv run pc --live-write transactions update 9001 --category-id 14 --tag reimbursable
uv run pc --live-write transactions split 9001 --item 25.00:14:Groceries --item 15.00:15:Household
uv run pc --live-write transactions unsplit 9001

# Record PII-scrubbed VCR cassettes once, then replay 100% offline
uv run pc --record-cassettes ./cassettes accounts list
uv run pc --replay-cassettes ./cassettes accounts list

# Offline static SPA JS/HAR bundle route discovery & catalog diff
uv run pc discover-routes ./downloaded-spa-bundles/
uv run pc routes --domain transactions
```

## Safety Tiers & MCP Server

Every route in `ROUTE_CATALOG` carries an `EndpointSafety` tier:
- `READ` — Portfolio, history, transaction, planner, profile, and read-only transfer queries.
- `AUTH_FLOW` — `MYERIRA` MultiAuth and legacy `identifyUser` / MFA endpoints.
- `DASHBOARD_MUTATION` — Blocked under `MutationPolicy.READ_ONLY`; simulated under `DRY_RUN`; executed under `LIVE_WRITE`.
- `FORBIDDEN_MONEY_MOVEMENT` — Money transfers (`submitTransfer`), microdeposits, trade/rebalance execution, and `deleteUser` are structurally blocked under all policies.

Run the MCP server over stdio (capped at `dry_run` by default unless `--mutation-policy live_write` is passed explicitly):

```powershell
uv run personal-capital-mcp --mutation-policy dry_run
```
