"""Deterministic JSON-ready serialization for frozen domain models and RPC receipts."""

from __future__ import annotations

from dataclasses import fields, is_dataclass
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any

from personal_capital._typing import is_obj_list, is_obj_tuple, is_str_dict
from personal_capital.enums import RawFieldInclusion


def serialize_model(
    value: Any,
    *,
    raw_inclusion: RawFieldInclusion = RawFieldInclusion.OMIT_RAW,
) -> Any:
    """Convert frozen domain models, Decimals, dates, and Enums into JSON-ready primitives."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, Decimal):
        return format(value, "f") if value.is_finite() else None
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        out: dict[str, Any] = {}
        for fld in fields(value):
            if fld.name == "raw" and raw_inclusion == RawFieldInclusion.OMIT_RAW:
                continue
            out[fld.name] = serialize_model(
                getattr(value, fld.name),
                raw_inclusion=raw_inclusion,
            )
        return out
    if is_str_dict(value):
        return {str(k): serialize_model(v, raw_inclusion=raw_inclusion) for k, v in value.items()}
    if is_obj_list(value) or is_obj_tuple(value):
        return [serialize_model(item, raw_inclusion=raw_inclusion) for item in value]
    return str(value)
