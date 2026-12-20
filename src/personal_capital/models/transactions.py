"""Transaction, split, recurring transaction, category, tag, and cashflow summary models."""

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
    CreditDebitKind,
    DuplicateState,
    EditabilityState,
    SortOrder,
    TransactionAccountingFlag,
    TransactionEditState,
    TransactionSplitState,
    TransactionStatus,
)
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    extract_unmapped_fields,
    first_dict_list,
    first_present,
    to_decimal,
    to_id_str,
    to_int,
    to_optional_date,
    to_optional_decimal,
    to_optional_int,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from decimal import Decimal

# Empower SPA system tag ID marking a transaction or split excluded from Cash Manager / Spending.
SYSTEM_TAG_EXCLUDE_CASH_MANAGER = 100003

_SPLIT_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "userTransactionId",
        "amount",
        "categoryId",
        "categoryName",
        "description",
        "includeInCashManager",
        "excludeSplit",
        "tags",
        "customTags",
    }
)

_TRANSACTION_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "userTransactionId",
        "userAccountId",
        "accountId",
        "accountRef",
        "transactionDate",
        "accountName",
        "description",
        "originalDescription",
        "simpleDescription",
        "merchant",
        "merchantId",
        "merchantType",
        "categoryId",
        "category",
        "categoryName",
        "categoryType",
        "originalCategoryId",
        "transactionType",
        "transactionTypeId",
        "subType",
        "investmentType",
        "amount",
        "originalAmount",
        "runningBalance",
        "quantity",
        "price",
        "symbol",
        "ticker",
        "currency",
        "status",
        "isEditable",
        "includeInCashManager",
        "isCashIn",
        "isCashOut",
        "isIncome",
        "isSpending",
        "isCredit",
        "isDebit",
        "isInterest",
        "isCost",
        "isDuplicate",
        "isEdited",
        "memo",
        "note",
        "notes",
        "catKeyword",
        "checkNumber",
        "tags",
        "customTags",
        "hasSplits",
        "splits",
    }
)

_SUMMARY_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "transactions",
        "moneyIn",
        "moneyOut",
        "netCashflow",
        "averageIn",
        "averageOut",
        "startDate",
        "endDate",
    }
)

_CATEGORY_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "transactionCategoryId",
        "categoryId",
        "name",
        "categoryName",
        "type",
        "categoryType",
        "isCustom",
        "editable",
    }
)

_TAG_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "tagId",
        "id",
        "name",
        "tagName",
        "tag",
        "value",
    }
)

_RECURRING_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "recurringTransactionId",
        "id",
        "userAccountId",
        "accountName",
        "description",
        "merchant",
        "categoryId",
        "categoryName",
        "amount",
        "frequency",
        "interval",
        "nextDate",
        "nextExpectedDate",
        "lastDate",
        "lastTransactionDate",
        "currency",
    }
)

_ACCOUNTING_FLAG_MAP: tuple[tuple[str, TransactionAccountingFlag], ...] = (
    ("isCashIn", TransactionAccountingFlag.CASH_IN),
    ("isCashOut", TransactionAccountingFlag.CASH_OUT),
    ("isIncome", TransactionAccountingFlag.INCOME),
    ("isSpending", TransactionAccountingFlag.SPENDING),
    ("isCredit", TransactionAccountingFlag.CREDIT),
    ("isDebit", TransactionAccountingFlag.DEBIT),
    ("isInterest", TransactionAccountingFlag.INTEREST),
    ("isCost", TransactionAccountingFlag.COST),
)


def _classify_direction(raw: dict[str, Any]) -> CashflowDirection:
    if raw.get("isCashIn") is True or raw.get("isIncome") is True or raw.get("isCredit") is True:
        return CashflowDirection.INFLOW
    if raw.get("isCashOut") is True or raw.get("isSpending") is True or raw.get("isCost") is True:
        return CashflowDirection.OUTFLOW
    return CashflowDirection.NEUTRAL


def _classify_credit_debit(raw: dict[str, Any]) -> CreditDebitKind:
    if raw.get("isCredit") is True:
        return CreditDebitKind.CREDIT
    if raw.get("isDebit") is True:
        return CreditDebitKind.DEBIT
    return CreditDebitKind.UNSPECIFIED


def _extract_accounting_flags(raw: dict[str, Any]) -> tuple[TransactionAccountingFlag, ...]:
    return tuple(flag for key, flag in _ACCOUNTING_FLAG_MAP if raw.get(key) is True)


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
class TransactionSplit:
    """Categorized child split allocation embedded inside a parent `Transaction`."""

    user_transaction_id: int
    amount: Decimal
    category_id: int
    category_name: str = ""
    description: str = ""
    cash_manager_inclusion: CashManagerInclusion = CashManagerInclusion.INCLUDED
    tags: tuple[str, ...] = ()
    user_tag_ids: tuple[int, ...] = ()
    system_tag_ids: tuple[int, ...] = ()
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class Transaction:
    """Canonical lossless representation of an Empower account or investment transaction."""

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
    account_id: str = ""
    merchant_type: str = ""
    investment_type: str = ""
    original_category_id: int | None = None
    transaction_type_id: int | None = None
    running_balance: Decimal | None = None
    memo: str = ""
    category_keyword: str = ""
    check_number: str = ""
    credit_debit: CreditDebitKind = CreditDebitKind.UNSPECIFIED
    duplicate_state: DuplicateState = DuplicateState.NORMAL
    edit_state: TransactionEditState = TransactionEditState.UNEDITED
    accounting_flags: tuple[TransactionAccountingFlag, ...] = ()
    user_tag_ids: tuple[int, ...] = ()
    system_tag_ids: tuple[int, ...] = ()
    split_state: TransactionSplitState = TransactionSplitState.UNSPLIT
    splits: tuple[TransactionSplit, ...] = ()
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class RecurringTransaction:
    """Detected or scheduled recurring transaction from `/recurringTransaction/*`."""

    recurring_transaction_id: str
    user_account_id: int
    account_name: str
    description: str
    merchant: str
    category_id: int
    category_name: str
    amount: Decimal
    frequency: str
    next_date: date | None = None
    last_date: date | None = None
    currency: str = "USD"
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class TransactionCategory:
    """System or custom user transaction category."""

    category_id: int
    name: str
    kind: CategoryKind
    origin: AccountOrigin
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class TransactionTag:
    """User-defined transaction tag."""

    tag_id: int
    name: str
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class TransactionsSummary:
    """Cashflow totals returned alongside `/transaction/getUserTransactions`."""

    money_in: Decimal
    money_out: Decimal
    net_cashflow: Decimal
    average_in: Decimal | None = None
    average_out: Decimal | None = None
    start_date: date | None = None
    end_date: date | None = None
    extra_fields: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class TransactionsSnapshot:
    """Transactions, distinct referenced categories, and aggregate cashflow summary."""

    transactions: tuple[Transaction, ...]
    categories: tuple[TransactionCategory, ...]
    summary: TransactionsSummary


def _collect_tag_entries(
    entries: list[Any],
    *,
    names_out: list[str],
    ids_out: list[int],
) -> None:
    for entry in entries:
        if isinstance(entry, str):
            txt = clean_text(entry)
            if txt and txt not in names_out:
                names_out.append(txt)
            continue
        if is_str_dict(entry):
            tag_id = to_optional_int(first_present(entry, "tagId", "id"))
            if tag_id is not None and tag_id not in ids_out:
                ids_out.append(tag_id)
            txt = clean_text(first_present(entry, "name", "tagName", "tag", "value"))
            if txt and txt not in names_out:
                names_out.append(txt)
            continue
        tag_id = to_optional_int(entry)
        if tag_id is not None and tag_id not in ids_out:
            ids_out.append(tag_id)


def _collect_system_tag_ids(entries: list[Any], *, ids_out: list[int]) -> None:
    for entry in entries:
        raw_val = first_present(entry, "tagId", "id") if is_str_dict(entry) else entry
        tag_id = to_optional_int(raw_val)
        if tag_id is not None and tag_id not in ids_out:
            ids_out.append(tag_id)


def _extract_tag_bundle(
    raw_tags: object,
    raw_custom_tags: object,
    *,
    tag_names: Mapping[int, str] | None = None,
) -> tuple[tuple[str, ...], tuple[int, ...], tuple[int, ...]]:
    names: list[str] = []
    user_ids: list[int] = []
    system_ids: list[int] = []

    if is_obj_list(raw_tags):
        _collect_tag_entries(raw_tags, names_out=names, ids_out=user_ids)
    elif is_str_dict(raw_tags):
        u_list = raw_tags.get("userTags")
        s_list = raw_tags.get("systemTags")
        if is_obj_list(u_list):
            _collect_tag_entries(u_list, names_out=names, ids_out=user_ids)
        if is_obj_list(s_list):
            _collect_system_tag_ids(s_list, ids_out=system_ids)

    if is_obj_list(raw_custom_tags):
        _collect_tag_entries(raw_custom_tags, names_out=names, ids_out=user_ids)
    elif is_str_dict(raw_custom_tags):
        u_list = raw_custom_tags.get("userTags")
        s_list = raw_custom_tags.get("systemTags")
        if is_obj_list(u_list):
            _collect_tag_entries(u_list, names_out=names, ids_out=user_ids)
        if is_obj_list(s_list):
            _collect_system_tag_ids(s_list, ids_out=system_ids)

    if tag_names:
        for tid in user_ids:
            resolved = clean_text(tag_names.get(tid))
            if resolved and resolved not in names:
                names.append(resolved)

    return tuple(names), tuple(user_ids), tuple(system_ids)


def parse_transaction_split(
    raw: dict[str, Any],
    *,
    category_names: Mapping[int, str] | None = None,
    tag_names: Mapping[int, str] | None = None,
) -> TransactionSplit:
    """Parse one embedded child split entry inside `transaction['splits']`."""
    cat_id = to_int(raw.get("categoryId"))
    cat_name = clean_text(raw.get("categoryName"))
    if not cat_name and category_names and cat_id in category_names:
        cat_name = clean_text(category_names[cat_id])

    tags, user_tag_ids, system_tag_ids = _extract_tag_bundle(
        raw.get("tags"),
        raw.get("customTags"),
        tag_names=tag_names,
    )
    is_excluded = (
        raw.get("includeInCashManager") is False
        or raw.get("excludeSplit") is True
        or SYSTEM_TAG_EXCLUDE_CASH_MANAGER in system_tag_ids
    )
    inclusion = CashManagerInclusion.EXCLUDED if is_excluded else CashManagerInclusion.INCLUDED
    return TransactionSplit(
        user_transaction_id=to_int(raw.get("userTransactionId")),
        amount=to_decimal(raw.get("amount")),
        category_id=cat_id,
        category_name=cat_name,
        description=clean_text(raw.get("description")),
        cash_manager_inclusion=inclusion,
        tags=tags,
        user_tag_ids=user_tag_ids,
        system_tag_ids=system_tag_ids,
        extra_fields=extract_unmapped_fields(raw, _SPLIT_CONSUMED_KEYS),
        raw=dict(raw),
    )


def parse_transaction(
    raw: dict[str, Any],
    *,
    category_names: Mapping[int, str] | None = None,
    tag_names: Mapping[int, str] | None = None,
) -> Transaction:
    """Parse one raw transaction dictionary from `/transaction/getUserTransactions`."""
    dt = to_optional_date(raw.get("transactionDate")) or date(1970, 1, 1)
    editable = (
        EditabilityState.EDITABLE if raw.get("isEditable") is True else EditabilityState.LOCKED
    )
    tags, user_tag_ids, system_tag_ids = _extract_tag_bundle(
        raw.get("tags"),
        raw.get("customTags"),
        tag_names=tag_names,
    )
    is_excluded = raw.get("includeInCashManager") is False or (
        raw.get("includeInCashManager") is not True
        and SYSTEM_TAG_EXCLUDE_CASH_MANAGER in system_tag_ids
    )
    inclusion = CashManagerInclusion.EXCLUDED if is_excluded else CashManagerInclusion.INCLUDED

    parsed_splits = tuple(
        parse_transaction_split(
            sp_item,
            category_names=category_names,
            tag_names=tag_names,
        )
        for sp_item in as_dict_list(raw.get("splits"))
    )
    split_state = (
        TransactionSplitState.SPLIT
        if parsed_splits or raw.get("hasSplits") is True
        else TransactionSplitState.UNSPLIT
    )
    cat_id = to_int(raw.get("categoryId"))
    cat_name = clean_text(first_present(raw, "categoryName", "category"))
    if not cat_name and category_names and cat_id in category_names:
        cat_name = clean_text(category_names[cat_id])

    dup_state = (
        DuplicateState.DUPLICATE if raw.get("isDuplicate") is True else DuplicateState.NORMAL
    )
    edit_state = (
        TransactionEditState.USER_EDITED
        if raw.get("isEdited") is True
        else TransactionEditState.UNEDITED
    )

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
        category_id=cat_id,
        category_name=cat_name,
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
        tags=tags,
        account_id=to_id_str(raw, "accountId", "accountRef"),
        merchant_type=clean_text(raw.get("merchantType")),
        investment_type=clean_text(raw.get("investmentType")),
        original_category_id=to_optional_int(raw.get("originalCategoryId")),
        transaction_type_id=to_optional_int(raw.get("transactionTypeId")),
        running_balance=to_optional_decimal(raw.get("runningBalance")),
        memo=clean_text(first_present(raw, "memo", "note", "notes")),
        category_keyword=clean_text(raw.get("catKeyword")),
        check_number=to_id_str(raw, "checkNumber"),
        credit_debit=_classify_credit_debit(raw),
        duplicate_state=dup_state,
        edit_state=edit_state,
        accounting_flags=_extract_accounting_flags(raw),
        user_tag_ids=user_tag_ids,
        system_tag_ids=system_tag_ids,
        split_state=split_state,
        splits=parsed_splits,
        extra_fields=extract_unmapped_fields(raw, _TRANSACTION_CONSUMED_KEYS),
        raw=dict(raw),
    )


def parse_transactions_snapshot(
    sp_data: dict[str, Any],
    *,
    sort_order: SortOrder = SortOrder.DESCENDING,
    category_names: Mapping[int, str] | None = None,
    tag_names: Mapping[int, str] | None = None,
) -> TransactionsSnapshot:
    """Parse `/transaction/getUserTransactions` spData with deterministic client-side sorting."""
    raw_rows = as_dict_list(sp_data.get("transactions"))
    resolved_cat_names: dict[int, str] = dict(category_names) if category_names else {}
    for item in raw_rows:
        cid = to_int(item.get("categoryId"))
        cname = clean_text(first_present(item, "categoryName", "category"))
        if cid and cname and cid not in resolved_cat_names:
            resolved_cat_names[cid] = cname
        for sp_item in as_dict_list(item.get("splits")):
            scid = to_int(sp_item.get("categoryId"))
            scname = clean_text(first_present(sp_item, "categoryName", "category"))
            if scid and scname and scid not in resolved_cat_names:
                resolved_cat_names[scid] = scname

    parsed_txns = [
        parse_transaction(
            item,
            category_names=resolved_cat_names,
            tag_names=tag_names,
        )
        for item in raw_rows
    ]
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
    for txn in parsed_txns:
        for sp in txn.splits:
            if sp.category_id and sp.category_id not in seen_cats:
                seen_cats[sp.category_id] = TransactionCategory(
                    category_id=sp.category_id,
                    name=sp.category_name,
                    kind=CategoryKind.UNCATEGORIZED,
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
        start_date=to_optional_date(sp_data.get("startDate")),
        end_date=to_optional_date(sp_data.get("endDate")),
        extra_fields=extract_unmapped_fields(sp_data, _SUMMARY_CONSUMED_KEYS),
    )
    return TransactionsSnapshot(
        transactions=tuple(parsed_txns),
        categories=tuple(sorted(seen_cats.values(), key=lambda c: c.category_id)),
        summary=summary,
    )


def parse_recurring_transactions(
    sp_data: dict[str, Any] | list[Any],
) -> tuple[RecurringTransaction, ...]:
    """Parse `/recurringTransaction/getRecurringTransactions` spData."""
    rows = (
        first_dict_list(sp_data, "recurringTransactions", "transactions", "items")
        if is_str_dict(sp_data)
        else as_dict_list(sp_data)
    )
    results = [
        RecurringTransaction(
            recurring_transaction_id=to_id_str(item, "recurringTransactionId", "id"),
            user_account_id=to_int(item.get("userAccountId")),
            account_name=clean_text(item.get("accountName")),
            description=clean_text(item.get("description")),
            merchant=clean_text(item.get("merchant")),
            category_id=to_int(item.get("categoryId")),
            category_name=clean_text(item.get("categoryName")),
            amount=to_decimal(item.get("amount")),
            frequency=clean_text(first_present(item, "frequency", "interval")),
            next_date=to_optional_date(first_present(item, "nextDate", "nextExpectedDate")),
            last_date=to_optional_date(first_present(item, "lastDate", "lastTransactionDate")),
            currency=clean_text(item.get("currency"), default="USD"),
            extra_fields=extract_unmapped_fields(item, _RECURRING_CONSUMED_KEYS),
            raw=dict(item),
        )
        for item in rows
    ]
    results.sort(key=lambda r: (r.next_date or date(9999, 12, 31), r.recurring_transaction_id))
    return tuple(results)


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
                extra_fields=extract_unmapped_fields(item, _CATEGORY_CONSUMED_KEYS),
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
            extra_fields=extract_unmapped_fields(item, _TAG_CONSUMED_KEYS),
            raw=dict(item),
        )
        for item in rows
    ]
    results.sort(key=lambda t: (t.name.lower(), t.tag_id))
    return tuple(results)
