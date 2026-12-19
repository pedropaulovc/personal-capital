"""Shared validation and wire serialization helpers for domain services."""

from __future__ import annotations

import json
from datetime import date, datetime
from decimal import Decimal
from typing import TYPE_CHECKING

from personal_capital.exceptions import EmpowerConfigurationError

if TYPE_CHECKING:
    from collections.abc import Sequence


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


def _format_finite_decimal_obj(raw: object, *, field_name: str) -> str:
    if not isinstance(raw, Decimal) or not raw.is_finite():
        raise EmpowerConfigurationError(f"{field_name} must be a finite Decimal, got {raw!r}.")
    return format(raw, "f")


def format_finite_decimal(value: Decimal, *, field_name: str) -> str:
    """Validate that a Decimal is finite (no NaN/Infinity) and format cleanly for wire transport."""
    return _format_finite_decimal_obj(value, field_name=field_name)


def encode_account_ids(account_ids: Sequence[int] | None) -> str:
    """Encode an optional sequence of integer userAccountIds to Empower's JSON array string."""
    if not account_ids:
        return "[]"
    validated = [_require_positive_int_obj(raw_id) for raw_id in account_ids]
    return json.dumps(validated, separators=(",", ":"))


def encode_required_account_ids(account_ids: Sequence[int]) -> str:
    """Require a non-empty sequence of positive integer userAccountIds and encode as JSON."""
    if not account_ids:
        raise EmpowerConfigurationError("account_ids must contain at least one account ID.")
    validated = [_require_positive_int_obj(raw_id) for raw_id in account_ids]
    return json.dumps(validated, separators=(",", ":"))


def encode_positive_ids(ids: Sequence[int], *, field_name: str) -> str:
    """Require a non-empty sequence of positive integers and encode as compact JSON array."""
    if not ids:
        raise EmpowerConfigurationError(f"{field_name} must not be empty.")
    validated = [_require_positive_int_obj(item, field_name=field_name) for item in ids]
    return json.dumps(validated, separators=(",", ":"))
