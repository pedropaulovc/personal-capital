"""Shared validation and wire serialization helpers for domain services."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import TYPE_CHECKING, Any, cast

from personal_capital._typing import is_obj_list, is_obj_tuple, is_str_dict
from personal_capital.enums import CashManagerInclusion, EmptyMappingPolicy
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.models.mutations import (
    MutationReceipt,
    TransactionSplitSpec,
    build_mutation_receipt,
)
from personal_capital.telemetry import normalize_field_key

if TYPE_CHECKING:
    from personal_capital.rpc import RpcClient

_RESERVED_PROTOCOL_KEYS: frozenset[str] = frozenset({"csrf", "apiclient", "lastserverchangeid"})
_STRICT_ISO_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_PLAIN_DECIMAL_RE = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)")
_GROUPED_US_DECIMAL_RE = re.compile(r"[+-]?\d{1,3}(?:,\d{3})+(?:\.\d*)?")


def _require_str(raw: object, *, message: str) -> str:
    if not isinstance(raw, str):
        raise EmpowerConfigurationError(message)
    return raw


def parse_iso_date_string(raw: str, *, field_name: str) -> date:
    """Parse a strict `YYYY-MM-DD` calendar date string (rejecting ISO week dates)."""
    text = _require_str(
        raw,
        message=f"{field_name} must be an ISO-8601 YYYY-MM-DD date string, got {raw!r}.",
    )
    cleaned = text.strip()
    if _STRICT_ISO_DATE_RE.fullmatch(cleaned) is None:
        raise EmpowerConfigurationError(
            f"{field_name} must be an ISO-8601 YYYY-MM-DD date string, got {raw!r}."
        )
    try:
        return date.fromisoformat(cleaned)
    except ValueError as exc:
        raise EmpowerConfigurationError(
            f"{field_name} must be an ISO-8601 YYYY-MM-DD date string, got {raw!r}."
        ) from exc


def _normalize_decimal_text(raw: str, *, field_name: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise EmpowerConfigurationError(f"{field_name} must be a finite decimal string.")
    if "," in cleaned:
        if _GROUPED_US_DECIMAL_RE.fullmatch(cleaned) is None:
            raise EmpowerConfigurationError(
                f"{field_name} has ambiguous comma placement {raw!r}; use '.' as decimal separator."
            )
        return cleaned.replace(",", "")
    if _PLAIN_DECIMAL_RE.fullmatch(cleaned) is None:
        raise EmpowerConfigurationError(
            f"{field_name} must be a finite decimal string, got {raw!r}."
        )
    return cleaned


def parse_finite_decimal_string(raw: str, *, field_name: str) -> Decimal:
    """Parse a finite decimal string (accepting `1234.56` or US `1,234.56`, rejecting `12,50`)."""
    text = _require_str(raw, message=f"{field_name} must be a finite decimal string.")
    normalized_text = _normalize_decimal_text(text, field_name=field_name)
    try:
        val = Decimal(normalized_text)
    except InvalidOperation as exc:
        raise EmpowerConfigurationError(
            f"{field_name} must be a finite decimal string, got {raw!r}."
        ) from exc
    if not val.is_finite() or abs(val.adjusted()) > 30:
        raise EmpowerConfigurationError(
            f"{field_name} must be a finite decimal within supported magnitude, got {raw!r}."
        )
    return val


def parse_enum_string[EnumT: Enum](
    raw: str,
    enum_cls: type[EnumT],
    *,
    field_name: str,
) -> EnumT:
    """Case-insensitively parse `raw` into a member of `enum_cls`."""
    text = _require_str(raw, message=f"{field_name} must be a string.")
    needle = text.strip().lower()
    by_lower = {str(member.value).lower(): member for member in enum_cls}
    matched = by_lower.get(needle)
    if matched is not None:
        return matched
    allowed = ", ".join(repr(str(member.value)) for member in enum_cls)
    raise EmpowerConfigurationError(f"Invalid {field_name} {raw!r}; expected one of: {allowed}.")


def _require_iso_date_obj(raw: object, *, field_name: str) -> str:
    if isinstance(raw, datetime) or not isinstance(raw, date):
        raise EmpowerConfigurationError(
            f"{field_name} must be a datetime.date (not datetime), got {raw!r}."
        )
    return raw.isoformat()


def require_iso_date(value: date, *, field_name: str) -> str:
    """Require an exact `datetime.date` (rejecting `datetime`) and serialize as YYYY-MM-DD."""
    return _require_iso_date_obj(value, field_name=field_name)


def validate_date_range(start_date: date, end_date: date) -> tuple[str, str]:
    """Validate that `start_date` and `end_date` are pure dates in non-inverted order."""
    start_iso = require_iso_date(start_date, field_name="start_date")
    end_iso = require_iso_date(end_date, field_name="end_date")
    if start_date > end_date:
        raise EmpowerConfigurationError(
            f"start_date ({start_iso}) must not be after end_date ({end_iso})."
        )
    return start_iso, end_iso


def _require_positive_int_obj(raw_id: object, *, field_name: str = "Account ID") -> int:
    if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id <= 0:
        raise EmpowerConfigurationError(f"{field_name} must be a positive integer, got {raw_id!r}.")
    return raw_id


def _require_non_negative_int_obj(raw_val: object, *, field_name: str) -> int:
    if isinstance(raw_val, bool) or not isinstance(raw_val, int) or raw_val < 0:
        raise EmpowerConfigurationError(
            f"{field_name} must be a non-negative integer, got {raw_val!r}."
        )
    return raw_val


def require_non_negative_int(value: int, *, field_name: str) -> int:
    """Require an exact `int >= 0` (rejecting booleans and floats)."""
    return _require_non_negative_int_obj(value, field_name=field_name)


def _require_rows_per_page_obj(raw_val: object) -> int:
    if (
        isinstance(raw_val, bool)
        or not isinstance(raw_val, int)
        or (raw_val != -1 and raw_val <= 0)
    ):
        raise EmpowerConfigurationError(
            f"rows_per_page must be an integer equal to -1 (all) or > 0, got {raw_val!r}."
        )
    return raw_val


def require_rows_per_page(value: int) -> int:
    """Require `rows_per_page` to be an exact `int` equal to `-1` or `> 0`."""
    return _require_rows_per_page_obj(value)


def _require_calendar_year_obj(raw_val: object) -> int:
    if isinstance(raw_val, bool) or not isinstance(raw_val, int) or not (1900 <= raw_val <= 9999):
        raise EmpowerConfigurationError(
            f"year must be an integer calendar year in 1900..9999, got {raw_val!r}."
        )
    return raw_val


def require_calendar_year(value: int) -> int:
    """Require `year` to be an exact `int` calendar year in `1900..9999`."""
    return _require_calendar_year_obj(value)


def require_positive_int(value: int, *, field_name: str) -> int:
    """Validate that `value` is a strictly positive integer (rejecting booleans and floats)."""
    return _require_positive_int_obj(value, field_name=field_name)


def _require_non_empty_text_obj(raw: object, *, field_name: str) -> str:
    if not isinstance(raw, str):
        raise EmpowerConfigurationError(f"{field_name} must be a string.")
    cleaned = raw.strip()
    if not cleaned:
        raise EmpowerConfigurationError(f"{field_name} must not be empty.")
    return cleaned


def require_non_empty_text(value: str, *, field_name: str) -> str:
    """Validate that `value` contains non-whitespace characters and return stripped text."""
    return _require_non_empty_text_obj(value, field_name=field_name)


def require_enum_member[EnumT: Enum](
    raw: object,
    enum_cls: type[EnumT],
    *,
    field_name: str,
) -> EnumT:
    """Validate at runtime that `raw` is an exact member of `enum_cls`."""
    if not isinstance(raw, enum_cls):
        raise EmpowerConfigurationError(
            f"{field_name} must be a {enum_cls.__name__} member, got {raw!r}."
        )
    return raw


def _format_finite_decimal_obj(raw: object, *, field_name: str) -> str:
    if not isinstance(raw, Decimal) or not raw.is_finite():
        raise EmpowerConfigurationError(f"{field_name} must be a finite Decimal, got {raw!r}.")
    if abs(raw.adjusted()) > 30:
        raise EmpowerConfigurationError(
            f"{field_name} Decimal magnitude out of supported range, got {raw!r}."
        )
    normalized = raw.copy_abs() if raw.is_zero() else raw
    return format(normalized, "f")


def format_finite_decimal(value: Decimal, *, field_name: str) -> str:
    """Validate that a Decimal is finite (normalizing `-0.00` to `0.00`) and format cleanly."""
    return _format_finite_decimal_obj(value, field_name=field_name)


def _reject_string_or_bytes_sequence(raw_seq: object, *, field_name: str) -> None:
    if isinstance(raw_seq, (str, bytes, bytearray)):
        raise EmpowerConfigurationError(
            f"{field_name} must be a sequence of items, not a bare {type(raw_seq).__name__}."
        )


def encode_positive_ids(
    ids: Sequence[int],
    *,
    field_name: str,
    item_label: str | None = None,
) -> str:
    """Require a non-empty sequence of positive integers (rejecting str/bytes) and encode JSON."""
    _reject_string_or_bytes_sequence(ids, field_name=field_name)
    materialized = list(ids)
    label = item_label if item_label is not None else field_name
    if not materialized:
        suffix = "account ID" if label == "Account ID" else "ID"
        raise EmpowerConfigurationError(f"{field_name} must contain at least one {suffix}.")
    validated = [_require_positive_int_obj(item, field_name=label) for item in materialized]
    return json.dumps(validated, separators=(",", ":"))


def encode_account_ids(account_ids: Sequence[int] | None) -> str:
    """Encode an optional sequence of integer userAccountIds to Empower's JSON array string."""
    if account_ids is None:
        return "[]"
    _reject_string_or_bytes_sequence(account_ids, field_name="account_ids")
    materialized = list(account_ids)
    if not materialized:
        return "[]"
    return encode_positive_ids(materialized, field_name="account_ids", item_label="Account ID")


def encode_required_account_ids(account_ids: Sequence[int]) -> str:
    """Require a non-empty sequence of positive integer userAccountIds and encode as JSON."""
    return encode_positive_ids(account_ids, field_name="account_ids", item_label="Account ID")


def encode_non_empty_texts(values: Sequence[str], *, field_name: str) -> str:
    """Require a non-empty sequence of non-blank strings (rejecting bare str/bytes) as JSON."""
    _reject_string_or_bytes_sequence(values, field_name=field_name)
    materialized = list(values)
    if not materialized:
        raise EmpowerConfigurationError(f"{field_name} must not be empty.")
    cleaned = [require_non_empty_text(item, field_name=field_name) for item in materialized]
    return json.dumps(cleaned, separators=(",", ":"))


def sanitize_wire_json_value(value: Any, *, field_name: str) -> Any:
    """Recursively normalize Decimals, dates, and Enums for RFC-8259 JSON encoding."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EmpowerConfigurationError(f"{field_name} contains non-finite float {value!r}.")
        return value
    if isinstance(value, Decimal):
        return format_finite_decimal(value, field_name=field_name)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Mapping):
        typed_map = cast("Mapping[object, Any]", value)
        out: dict[str, Any] = {}
        for k, v in typed_map.items():
            if not isinstance(k, str) or not k.strip():
                raise EmpowerConfigurationError(
                    f"{field_name} keys must be non-empty strings, got {k!r}."
                )
            if v is None:
                continue
            out[k] = sanitize_wire_json_value(v, field_name=f"{field_name}.{k}")
        return out
    if is_obj_list(value) or is_obj_tuple(value):
        return [sanitize_wire_json_value(item, field_name=field_name) for item in value]
    raise EmpowerConfigurationError(
        f"Unsupported wire JSON value type {type(value).__name__} in {field_name}."
    )


def encode_wire_json(value: Any, *, field_name: str) -> str:
    """Serialize `value` to compact RFC-8259 JSON, formatting finite Decimals/dates safely."""
    sanitized = sanitize_wire_json_value(value, field_name=field_name)
    return json.dumps(sanitized, separators=(",", ":"), allow_nan=False)


def validate_mutation_mapping(
    mapping: object,
    *,
    field_name: str,
    reserved_keys: frozenset[str] = frozenset(),
    empty_policy: EmptyMappingPolicy = EmptyMappingPolicy.REJECT_EMPTY,
) -> dict[str, Any]:
    """Validate a caller mapping, stripping None entries and rejecting reserved/protocol keys."""
    if not isinstance(mapping, Mapping):
        raise EmpowerConfigurationError(f"{field_name} must be a mapping, got {mapping!r}.")
    typed_mapping = cast("Mapping[object, Any]", mapping)

    normalized_reserved = _RESERVED_PROTOCOL_KEYS | frozenset(
        normalize_field_key(k) for k in reserved_keys
    )
    cleaned: dict[str, Any] = {}
    for raw_k, raw_v in typed_mapping.items():
        if not isinstance(raw_k, str) or not raw_k.strip():
            raise EmpowerConfigurationError(
                f"{field_name} keys must be non-empty strings, got {raw_k!r}."
            )
        norm_k = normalize_field_key(raw_k)
        if norm_k in normalized_reserved:
            raise EmpowerConfigurationError(
                f"{field_name} cannot override reserved parameter or protocol key {raw_k!r}."
            )
        if raw_v is None:
            continue
        cleaned[raw_k] = sanitize_wire_json_value(raw_v, field_name=f"{field_name}.{raw_k}")

    if empty_policy == EmptyMappingPolicy.REJECT_EMPTY and not cleaned:
        raise EmpowerConfigurationError(f"{field_name} must contain at least one non-None field.")
    return cleaned


def encode_one_tag_item(raw_item: object, *, field_prefix: str = "") -> int | str:
    """Validate a single tag entry as a positive integer tag ID or non-empty string tag name."""
    id_field = f"{field_prefix}tag_id" if field_prefix else "tag_id"
    str_field = f"{field_prefix}tag" if field_prefix else "tag"
    label = f"{field_prefix}tags items" if field_prefix else "Tag item"
    if isinstance(raw_item, bool):
        raise EmpowerConfigurationError(
            f"{label} must be integer tag IDs or string tag names, not bool."
        )
    if isinstance(raw_item, int):
        return require_positive_int(raw_item, field_name=id_field)
    if isinstance(raw_item, str):
        return require_non_empty_text(raw_item, field_name=str_field)
    raise EmpowerConfigurationError(
        f"{label} must be integer tag IDs or string tag names, got {raw_item!r}."
    )


def _coerce_split_amount(raw_amt: object) -> Decimal:
    if raw_amt is None or isinstance(raw_amt, bool):
        raise EmpowerConfigurationError("split.amount is required and must be a finite decimal.")
    if isinstance(raw_amt, Decimal):
        val = raw_amt
    elif isinstance(raw_amt, int):
        val = Decimal(raw_amt)
    elif isinstance(raw_amt, float):
        if not math.isfinite(raw_amt):
            raise EmpowerConfigurationError(
                f"split.amount must be a finite decimal, got {raw_amt!r}."
            )
        val = Decimal(str(raw_amt))
    elif isinstance(raw_amt, str):
        return parse_finite_decimal_string(raw_amt, field_name="split.amount")
    else:
        raise EmpowerConfigurationError(f"split.amount must be a finite decimal, got {raw_amt!r}.")
    if not val.is_finite() or abs(val.adjusted()) > 30:
        raise EmpowerConfigurationError(
            f"split.amount must be a finite decimal within supported magnitude, got {raw_amt!r}."
        )
    return val


def parse_split_spec_mapping(entry: object) -> TransactionSplitSpec:
    """Validate and parse a JSON/dict split item into a `TransactionSplitSpec`."""
    if not is_str_dict(entry):
        raise EmpowerConfigurationError("Each split item must be a mapping/object.")

    amt = _coerce_split_amount(entry.get("amount"))

    raw_cid = entry.get("category_id")
    if raw_cid is None:
        raw_cid = entry.get("categoryId")
    if isinstance(raw_cid, bool) or not isinstance(raw_cid, int):
        raise EmpowerConfigurationError(
            f"split.category_id must be a positive integer, got {raw_cid!r}."
        )
    cid = require_positive_int(raw_cid, field_name="split.category_id")

    raw_desc = entry.get("description")
    if raw_desc is None:
        desc = ""
    elif isinstance(raw_desc, str):
        desc = raw_desc.strip()
    else:
        raise EmpowerConfigurationError(
            f"split.description must be a string or null, got {raw_desc!r}."
        )

    raw_tags = entry.get("tags")
    tags: tuple[int | str, ...] = ()
    if raw_tags is not None:
        if not is_obj_list(raw_tags) and not is_obj_tuple(raw_tags):
            raise EmpowerConfigurationError(
                "split.tags must be a list of integer tag IDs or string tag names."
            )
        tags = tuple(encode_one_tag_item(raw_tag, field_prefix="split.") for raw_tag in raw_tags)

    cm_raw = entry.get("cash_manager_inclusion")
    cm: CashManagerInclusion | None = None
    if cm_raw is not None:
        if not isinstance(cm_raw, str):
            raise EmpowerConfigurationError("split.cash_manager_inclusion must be a string.")
        if cm_raw.strip():
            cm = parse_enum_string(
                cm_raw,
                CashManagerInclusion,
                field_name="split.cash_manager_inclusion",
            )

    return TransactionSplitSpec(
        amount=amt,
        category_id=cid,
        description=desc,
        tags=tags,
        cash_manager_inclusion=cm,
    )


def call_mapping_mutation(
    rpc: RpcClient,
    endpoint: str,
    mapping: Mapping[str, Any],
    *,
    field_name: str = "payload",
    fixed_fields: Mapping[str, str] | None = None,
) -> MutationReceipt:
    """Validate `mapping`, merge any `fixed_fields`, execute `endpoint`, and return a receipt."""
    empty_reserved: frozenset[str] = frozenset()
    reserved: frozenset[str] = frozenset(fixed_fields.keys()) if fixed_fields else empty_reserved
    validated = validate_mutation_mapping(
        mapping,
        field_name=field_name,
        reserved_keys=reserved,
    )
    if fixed_fields:
        validated.update(fixed_fields)
    env = rpc.call(endpoint, validated)
    return build_mutation_receipt(env)
