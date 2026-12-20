# CLI reference

The `pc` command exposes the same read, write, session, and discovery operations as `EmpowerClient`. Every command prints deterministic JSON with exact `Decimal` strings.

## Common read commands

```powershell
pc accounts list
pc accounts types
pc accounts bills
pc holdings list --consolidation consolidated
pc holdings classified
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
pc profile devices
pc profile persons
pc profile messages
```

## Mutations

Mutations require `--dry-run` (prints a redacted request preview without sending traffic) or `--live-write` (executes the RPC):

```powershell
pc --dry-run tags create tax-2026
pc --live-write transactions update 9001 --category-id 14 --tag reimbursable
pc --live-write transactions split 9001 --item 25.00:14:Groceries --item 15.00:15:Household
pc --live-write transactions unsplit 9001
```

## Cassettes and offline replay

Record PII-scrubbed cassettes once, then replay without network access:

```powershell
pc --record-cassettes ./cassettes accounts list
pc --replay-cassettes ./cassettes accounts list
```

## Route catalog and SPA discovery

```powershell
pc routes --domain transactions
pc discover-routes ./downloaded-spa-bundles/
```
