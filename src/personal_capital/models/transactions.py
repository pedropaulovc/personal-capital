"""Transaction, category, tag, and cashflow summary domain models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict, is_obj_list, is_str_dict
from personal_capital.enums import (
    AccountOrigin,
    CashflowDirection,
    CashManagerInclusion,
    CategoryKind,
    EditabilityState,
    SortOrder,
    TransactionStatus,
)
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    first_dict_list,
    first_present,
    to_decimal,
    to_id_str,
    to_int,
    to_optional_date,
    to_optional_decimal,
)

if TYPE_CHECKING:
    from decimal import Decimal


def _classify_direction(raw: dict[str, Any]) -> CashflowDirection:
    if raw.get("isCashIn") is True or raw.get("isIncome") is True or raw.get("isCredit") is True:
        return CashflowDirection.INFLOW
    if raw.get("isCashOut") is True or raw.get("isSpending") is True or raw.get("isCost") is True:
        return CashflowDirection.OUTFLOW
    return CashflowDirection.NEUTRAL


def _classify_status(raw_status: str) -> TransactionStatus:
    lowered = raw_status.lower()
    if lowered == "posted":
        return TransactionStatus.POSTED
    if lowered == "pending":
        return TransactionStatus.PENDING
    if lowered in ("cancelled", "canceled"):
        return TransactionStatus.CANCELLED
    return TransactionStatus.UNKNOWN


def _classify_category_kind(raw_kind: str) -> CategoryKind:
    upper = raw_kind.upper()
    if upper == "INCOME":
        return CategoryKind.INCOME
    if upper == "EXPENSE":
        return CategoryKind.EXPENSE
    if upper == "TRANSFER":
        return CategoryKind.TRANSFER
    return CategoryKind.UNCATEGORIZED


@dataclass(frozen=True, slots=True)
class Transaction:
    """Canonical representation of an Empower account or investment transaction."""

    user_transaction_id: int
    user_account_id: int
    transaction_date: date
    account_name: str
    description: str
    original_description: str
    simple_description: str
    merchant: str
    merchant_id: str
    category_id: int
    category_name: str
    category_type: str
    transaction_type: str
    sub_type: str
    amount: Decimal
    original_amount: Decimal | None = None
    quantity: Decimal | None = None
    price: Decimal | None = None
    symbol: str = ""
    currency: str = "USD"
    direction: CashflowDirection = CashflowDirection.NEUTRAL
    status: TransactionStatus = TransactionStatus.UNKNOWN
    editability: EditabilityState = EditabilityState.LOCKED
    cash_manager_inclusion: CashManagerInclusion = CashManagerInclusion.INCLUDED
    tags: tuple[str, ...] = ()
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class TransactionCategory:
    """System or custom user transaction category."""

    category_id: int
    name: str
    kind: CategoryKind
    origin: AccountOrigin
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class TransactionTag:
    """User-defined transaction tag."""

    tag_id: int
    name: str
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class TransactionsSummary:
    """Cashflow totals returned alongside `/transaction/getUserTransactions`."""

    money_in: Decimal
    money_out: Decimal
    net_cashflow: Decimal
    average_in: Decimal | None = None
    average_out: Decimal | None = None


@dataclass(frozen=True, slots=True)
class TransactionsSnapshot:
    """Transactions, distinct referenced categories, and aggregate cashflow summary."""

    transactions: tuple[Transaction, ...]
    categories: tuple[TransactionCategory, ...]
    summary: TransactionsSummary


def _extract_tags(raw_tags: object) -> tuple[str, ...]:
    if not is_obj_list(raw_tags):
        return ()
    names: list[str] = []
    for entry in raw_tags:
        if isinstance(entry, str):
            txt = clean_text(entry)
            if txt:
                names.append(txt)
            continue
        if is_str_dict(entry):
            txt = clean_text(first_present(entry, "name", "tag", "tagName"))
            if txt:
                names.append(txt)
    return tuple(names)


def parse_transaction(raw: dict[str, Any]) -> Transaction:
    """Parse one raw transaction dictionary from `/transaction/getUserTransactions`."""
    dt = to_optional_date(raw.get("transactionDate")) or date(1970, 1, 1)
    editable = (
        EditabilityState.EDITABLE if raw.get("isEditable") is True else EditabilityState.LOCKED
    )
    inclusion = (
        CashManagerInclusion.EXCLUDED
        if raw.get("includeInCashManager") is False
        else CashManagerInclusion.INCLUDED
    )
    parsed_tags = _extract_tags(raw.get("tags")) or _extract_tags(raw.get("customTags"))
    return Transaction(
        user_transaction_id=to_int(raw.get("userTransactionId")),
        user_account_id=to_int(raw.get("userAccountId")),
        transaction_date=dt,
        account_name=clean_text(raw.get("accountName")),
        description=clean_text(raw.get("description")),
        original_description=clean_text(raw.get("originalDescription")),
        simple_description=clean_text(raw.get("simpleDescription")),
        merchant=clean_text(raw.get("merchant")),
        merchant_id=to_id_str(raw, "merchantId"),
        category_id=to_int(raw.get("categoryId")),
        category_name=clean_text(raw.get("categoryName")),
        category_type=clean_text(raw.get("categoryType")),
        transaction_type=clean_text(raw.get("transactionType")),
        sub_type=clean_text(raw.get("subType")),
        amount=to_decimal(raw.get("amount")),
        original_amount=to_optional_decimal(raw.get("originalAmount")),
        quantity=to_optional_decimal(raw.get("quantity")),
        price=to_optional_decimal(raw.get("price")),
        symbol=clean_text(first_present(raw, "symbol", "ticker")),
        currency=clean_text(raw.get("currency"), default="USD"),
        direction=_classify_direction(raw),
        status=_classify_status(clean_text(raw.get("status"))),
        editability=editable,
        cash_manager_inclusion=inclusion,
        tags=parsed_tags,
        raw=dict(raw),
    )


def parse_transactions_snapshot(
    sp_data: dict[str, Any],
    *,
    sort_order: SortOrder = SortOrder.DESCENDING,
) -> TransactionsSnapshot:
    """Parse `/transaction/getUserTransactions` spData with deterministic client-side sorting."""
    parsed_txns = [parse_transaction(item) for item in as_dict_list(sp_data.get("transactions"))]
    is_reverse = sort_order == SortOrder.DESCENDING
    parsed_txns.sort(
        key=lambda t: (t.transaction_date, t.user_transaction_id),
        reverse=is_reverse,
    )

    seen_cats: dict[int, TransactionCategory] = {}
    for txn in parsed_txns:
        if txn.category_id and txn.category_id not in seen_cats:
            seen_cats[txn.category_id] = TransactionCategory(
                category_id=txn.category_id,
                name=txn.category_name,
                kind=_classify_category_kind(txn.category_type),
                origin=AccountOrigin.AGGREGATED,
            )

    money_in = to_decimal(sp_data.get("moneyIn"))
    money_out = to_decimal(sp_data.get("moneyOut"))
    parsed_net_cf = to_optional_decimal(sp_data.get("netCashflow"))
    net_cashflow = parsed_net_cf if parsed_net_cf is not None else (money_in - money_out)
    summary = TransactionsSummary(
        money_in=money_in,
        money_out=money_out,
        net_cashflow=net_cashflow,
        average_in=to_optional_decimal(sp_data.get("averageIn")),
        average_out=to_optional_decimal(sp_data.get("averageOut")),
    )
    return TransactionsSnapshot(
        transactions=tuple(parsed_txns),
        categories=tuple(sorted(seen_cats.values(), key=lambda c: c.category_id)),
        summary=summary,
    )


def parse_categories(sp_data: dict[str, Any] | list[Any]) -> tuple[TransactionCategory, ...]:
    """Parse `/transactioncategory/getCategories` spData."""
    raw_items = (
        first_dict_list(sp_data, "categories", "transactionCategories")
        if is_str_dict(sp_data)
        else as_dict_list(sp_data)
    )
    results: list[TransactionCategory] = []
    for item in raw_items:
        cat_id = to_int(first_present(item, "transactionCategoryId", "categoryId"))
        is_custom = item.get("isCustom") is True or item.get("editable") is True
        results.append(
            TransactionCategory(
                category_id=cat_id,
                name=clean_text(first_present(item, "name", "categoryName")),
                kind=_classify_category_kind(
                    clean_text(first_present(item, "type", "categoryType"))
                ),
                origin=AccountOrigin.MANUAL if is_custom else AccountOrigin.AGGREGATED,
                raw=dict(item),
            )
        )
    results.sort(key=lambda c: (c.name.lower(), c.category_id))
    return tuple(results)


def parse_tags(sp_data: dict[str, Any] | list[Any]) -> tuple[TransactionTag, ...]:
    """Parse `/transactiontag/getTags` spData."""
    rows = (
        first_dict_list(sp_data, "tags", "customTags")
        if is_str_dict(sp_data)
        else as_dict_list(sp_data)
    )
    results = [
        TransactionTag(
            tag_id=to_int(first_present(item, "tagId", "id")),
            name=clean_text(first_present(item, "name", "tagName", "tag", "value")),
            raw=dict(item),
        )
        for item in rows
    ]
    results.sort(key=lambda t: (t.name.lower(), t.tag_id))
    return tuple(results)
