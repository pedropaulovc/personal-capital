"""Account, institution site, contribution limit, and bill reminder domain models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict
from personal_capital.enums import (
    AccountCategoryGroup,
    AccountLifecycle,
    AccountOrigin,
    BalanceNature,
)
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    to_decimal,
    to_int,
    to_optional_date,
    to_optional_datetime,
    to_optional_decimal,
)

if TYPE_CHECKING:
    from datetime import date, datetime
    from decimal import Decimal

_CASH_PRODUCTS: frozenset[str] = frozenset({"BANK", "CHECKING", "SAVINGS", "CD", "MONEY_MARKET"})
_INVEST_GROUPS: frozenset[str] = frozenset({"RETIREMENT", "INVESTMENT", "EDUCATIONAL", "HEALTH"})
_INVEST_PRODUCTS: frozenset[str] = frozenset(
    {
        "INVESTMENT",
        "401K",
        "IRA",
        "ROTH_IRA",
        "BROKERAGE",
        "529",
        "SEP_IRA",
        "SIMPLE_IRA",
        "403B",
        "PENSION",
        "ANNUITY",
        "STOCK_PLAN",
        "HSA",
    }
)
_LOAN_PRODUCTS: frozenset[str] = frozenset(
    {"LOAN", "AUTO_LOAN", "STUDENT_LOAN", "HOME_EQUITY", "PERSONAL_LOAN"}
)


def classify_account_group(group_raw: str, product_raw: str) -> AccountCategoryGroup:
    """Map Empower's accountTypeGroup / productType to a canonical AccountCategoryGroup."""
    grp = group_raw.upper()
    prod = product_raw.upper()
    if grp == "BANK" or prod in _CASH_PRODUCTS:
        return AccountCategoryGroup.CASH
    if grp == "CREDIT_CARD" or prod == "CREDIT_CARD":
        return AccountCategoryGroup.CREDIT
    if grp == "MORTGAGE" or prod == "MORTGAGE":
        return AccountCategoryGroup.MORTGAGE
    if grp == "LOAN" or prod in _LOAN_PRODUCTS:
        return AccountCategoryGroup.LOAN
    if grp in _INVEST_GROUPS or prod in _INVEST_PRODUCTS:
        return AccountCategoryGroup.INVESTMENT
    return AccountCategoryGroup.OTHER


@dataclass(frozen=True, slots=True)
class Account:
    """Canonical representation of a linked or manual Empower account."""

    user_account_id: int
    account_id: str
    name: str
    original_name: str
    firm_name: str
    account_type: str
    account_type_group: str
    product_type: str
    category_group: AccountCategoryGroup
    nature: BalanceNature
    origin: AccountOrigin
    lifecycle: AccountLifecycle
    balance: Decimal
    available_cash: Decimal | None = None
    credit_limit: Decimal | None = None
    available_credit: Decimal | None = None
    min_payment: Decimal | None = None
    interest_rate: Decimal | None = None
    fees_per_year: Decimal | None = None
    fund_fees: Decimal | None = None
    total_fee: Decimal | None = None
    advisory_fee_percentage: Decimal | None = None
    currency: str = "USD"
    closed_date: date | None = None
    oldest_transaction_date: date | None = None
    last_refreshed_at: datetime | None = None
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class AccountsSummary:
    """Aggregate portfolio and net-worth totals returned alongside getAccounts2."""

    networth: Decimal
    assets: Decimal
    liabilities: Decimal
    cash_total: Decimal
    investment_total: Decimal
    credit_card_total: Decimal
    mortgage_total: Decimal
    loan_total: Decimal
    other_asset_total: Decimal
    other_liability_total: Decimal


@dataclass(frozen=True, slots=True)
class AccountsSnapshot:
    """Container pairing parsed accounts with aggregate balance totals."""

    accounts: tuple[Account, ...]
    summary: AccountsSummary


@dataclass(frozen=True, slots=True)
class BillReminder:
    """Upcoming credit card or loan bill reminder entry."""

    user_account_id: int
    account_name: str
    due_date: date | None
    amount_due: Decimal | None
    min_payment: Decimal | None
    statement_balance: Decimal | None
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class AccountTypeSpec:
    """Supported manual/custom account type definition returned by getAccountTypes2."""

    type_name: str
    group: str
    description: str
    nature: BalanceNature
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


def parse_account(raw: dict[str, Any]) -> Account:
    """Parse one raw account dict from `/newaccount/getAccounts2`."""
    user_account_id = to_int(raw.get("userAccountId"))
    raw_account_id = raw.get("accountId")
    account_id = (
        clean_text(raw_account_id)
        if isinstance(raw_account_id, str)
        else str(to_int(raw_account_id, default=user_account_id))
    )
    firm = clean_text(raw.get("firmName"))
    acct_type = clean_text(raw.get("accountType") or raw.get("accountTypeNew"))
    name = (
        clean_text(raw.get("name"))
        or clean_text(raw.get("accountName"))
        or f"{firm} {acct_type}".strip()
    )
    original_name = clean_text(raw.get("originalName"))
    grp_str = clean_text(raw.get("accountTypeGroup"))
    prod_str = clean_text(raw.get("productType"))
    category_group = classify_account_group(grp_str, prod_str)

    # Absent or null isAsset means asset; explicit False means liability.
    nature = BalanceNature.LIABILITY if raw.get("isAsset") is False else BalanceNature.ASSET
    is_manual_raw = raw.get("isManual") is True or raw.get("isCustom") is True
    origin = AccountOrigin.MANUAL if is_manual_raw else AccountOrigin.AGGREGATED

    closed_str = clean_text(raw.get("closedDate"))
    closed_dt = to_optional_date(closed_str) if closed_str else None
    is_closed = bool(closed_str) or raw.get("isClosed") is True
    lifecycle = AccountLifecycle.CLOSED if is_closed else AccountLifecycle.OPEN

    bal_raw = raw.get("balance") if raw.get("balance") is not None else raw.get("currentBalance")
    balance = to_decimal(bal_raw)

    return Account(
        user_account_id=user_account_id,
        account_id=account_id,
        name=name,
        original_name=original_name,
        firm_name=firm,
        account_type=acct_type,
        account_type_group=grp_str,
        product_type=prod_str,
        category_group=category_group,
        nature=nature,
        origin=origin,
        lifecycle=lifecycle,
        balance=balance,
        available_cash=to_optional_decimal(raw.get("availableCash")),
        credit_limit=to_optional_decimal(raw.get("creditLimit")),
        available_credit=to_optional_decimal(raw.get("availableCredit")),
        min_payment=to_optional_decimal(raw.get("minPayment")),
        interest_rate=to_optional_decimal(raw.get("interestRate")),
        fees_per_year=to_optional_decimal(raw.get("feesPerYear")),
        fund_fees=to_optional_decimal(raw.get("fundFees")),
        total_fee=to_optional_decimal(raw.get("totalFee")),
        advisory_fee_percentage=to_optional_decimal(raw.get("advisoryFeePercentage")),
        currency=clean_text(raw.get("currency"), default="USD"),
        closed_date=closed_dt,
        oldest_transaction_date=to_optional_date(raw.get("oldestTransactionDate")),
        last_refreshed_at=to_optional_datetime(raw.get("lastRefreshed")),
        raw=dict(raw),
    )


def parse_accounts_snapshot(sp_data: dict[str, Any]) -> AccountsSnapshot:
    """Parse spData from `/newaccount/getAccounts2` into an AccountsSnapshot."""
    accounts = tuple(parse_account(item) for item in as_dict_list(sp_data.get("accounts")))
    summary = AccountsSummary(
        networth=to_decimal(sp_data.get("networth")),
        assets=to_decimal(sp_data.get("assets")),
        liabilities=to_decimal(sp_data.get("liabilities")),
        cash_total=to_decimal(sp_data.get("cashAccountsTotal")),
        investment_total=to_decimal(sp_data.get("investmentAccountsTotal")),
        credit_card_total=to_decimal(sp_data.get("creditCardAccountsTotal")),
        mortgage_total=to_decimal(sp_data.get("mortgageAccountsTotal")),
        loan_total=to_decimal(sp_data.get("loanAccountsTotal")),
        other_asset_total=to_decimal(sp_data.get("otherAssetAccountsTotal")),
        other_liability_total=to_decimal(sp_data.get("otherLiabilitiesAccountsTotal")),
    )
    return AccountsSnapshot(accounts=accounts, summary=summary)


def parse_bill_reminders(sp_data: dict[str, Any]) -> tuple[BillReminder, ...]:
    """Parse spData from `/account/getBillReminders`."""
    rows = as_dict_list(sp_data.get("billReminders") or sp_data.get("reminders"))
    return tuple(
        BillReminder(
            user_account_id=to_int(item.get("userAccountId")),
            account_name=clean_text(item.get("accountName") or item.get("name")),
            due_date=to_optional_date(item.get("paymentDueDate") or item.get("dueDate")),
            amount_due=to_optional_decimal(item.get("amountDue") or item.get("paymentAmount")),
            min_payment=to_optional_decimal(item.get("minPayment")),
            statement_balance=to_optional_decimal(item.get("statementBalance")),
            raw=dict(item),
        )
        for item in rows
    )


def parse_account_types(sp_data: dict[str, Any]) -> tuple[AccountTypeSpec, ...]:
    """Parse spData from `/account/getAccountTypes2`."""
    rows = as_dict_list(sp_data.get("accountTypes") or sp_data.get("types"))
    return tuple(
        AccountTypeSpec(
            type_name=clean_text(item.get("name") or item.get("accountType")),
            group=clean_text(item.get("accountTypeGroup") or item.get("group")),
            description=clean_text(item.get("description") or item.get("displayName")),
            nature=BalanceNature.LIABILITY if item.get("isAsset") is False else BalanceNature.ASSET,
            raw=dict(item),
        )
        for item in rows
    )
