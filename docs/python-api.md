# Python client

`EmpowerClient` is the main entry point. It defaults to `MutationPolicy.READ_ONLY` and returns frozen dataclasses with exact `Decimal` values.

## Reading data

```python
from datetime import date
from personal_capital import EmpowerClient

with EmpowerClient.from_cached_session() as client:
    accounts = client.accounts.list_accounts()
    holdings = client.investments.list_holdings()
    nw = client.histories.get_net_worth(date(2026, 1, 1), date(2026, 12, 19))
    balances = client.histories.get_account_balances(date(2026, 12, 1), date(2026, 12, 19))
    txns = client.transactions.list_transactions(date(2026, 12, 1), date(2026, 12, 19))
    recurring = client.transactions.list_recurring_transactions()
    profile = client.profile.get_user_profile()
```

Domain services attached to `EmpowerClient`:

- `client.accounts`: linked and manual accounts, account types, bill reminders, refreshes, and manual account CRUD.
- `client.investments`: holdings, asset classification, quotes, performance, equity grants, and manual position CRUD.
- `client.histories`: net worth history and per-account balance history.
- `client.transactions`: transactions, bulk updates, manual transactions, splits, unsplit, cancellations, and recurring entries.
- `client.categories`: system and custom transaction categories.
- `client.tags`: custom transaction tags.
- `client.cashflow`: spending summaries, savings targets, user budgets, per-category budgets, annual cashflow, and read-only transfer history.
- `client.planners`: retirement plans and goals, financial planner overview, emergency fund, debt planner, college planner, and risk tolerance.
- `client.profile`: user profile, bound MFA devices, household persons, inbox messages, insights, and vault documents.

## Dry-run and live writes

Switch `mutation_policy` explicitly when you want to preview or run dashboard writes:

```python
from decimal import Decimal
from personal_capital import EmpowerClient, MutationPolicy

with EmpowerClient.from_cached_session(mutation_policy=MutationPolicy.DRY_RUN) as client:
    receipt = client.tags.create_tag("tax-deductible")
    print(receipt.execution_status, receipt.redacted_request_payload)

with EmpowerClient.from_cached_session(mutation_policy=MutationPolicy.LIVE_WRITE) as client:
    created = client.accounts.create_manual_account(
        name="Emergency Cash",
        account_type="CASH",
        balance=Decimal("10000.00"),
    )
```

Real-money transfers, microdeposits, trade or rebalance execution, and `deleteUser` stay blocked under every `MutationPolicy`.

## Lossless models

Parsed domain models retain unmapped wire fields in `extra_fields` so newer Empower fields are preserved rather than silently dropped. Use `serialize_model()` to convert models into JSON-ready Python primitives with `Decimal` values encoded as strings.
