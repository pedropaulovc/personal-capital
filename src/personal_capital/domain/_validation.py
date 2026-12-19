"""Shared validation and wire serialization helpers for domain services."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from personal_capital.exceptions import EmpowerConfigurationError

if TYPE_CHECKING:
    from collections.abc import Sequence
    from datetime import date


def validate_date_range(start_date: date, end_date: date) -> None:
    """Reject inverted date ranges before issuing an RPC call."""
    if start_date > end_date:
        raise EmpowerConfigurationError(
            f"start_date ({start_date.isoformat()}) must not be after "
            f"end_date ({end_date.isoformat()})."
        )


def encode_account_ids(account_ids: Sequence[int] | None) -> str:
    """Encode an optional sequence of integer userAccountIds to Empower's JSON array string."""
    if not account_ids:
        return "[]"
    validated: list[int] = []
    for raw_id in account_ids:
        if isinstance(raw_id, bool) or raw_id <= 0:
            raise EmpowerConfigurationError(
                f"Account ID must be a positive integer, got {raw_id!r}."
            )
        validated.append(raw_id)
    return json.dumps(validated, separators=(",", ":"))
