"""Shared validation and wire serialization helpers for domain services."""

from __future__ import annotations

import json
from datetime import date, datetime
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


def _require_positive_int_obj(raw_id: object) -> int:
    if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id <= 0:
        raise EmpowerConfigurationError(f"Account ID must be a positive integer, got {raw_id!r}.")
    return raw_id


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
