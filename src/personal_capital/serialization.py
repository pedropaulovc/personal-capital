"""Deterministic JSON-ready serialization for frozen domain models and RPC receipts."""

from __future__ import annotations

import math
from dataclasses import fields, is_dataclass
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any

from personal_capital._typing import is_obj_list, is_obj_tuple, is_str_dict
from personal_capital.enums import RawFieldInclusion
from personal_capital.rpc import SpError, SpHeader
from personal_capital.telemetry import REDACTED_PLACEHOLDER, redact_sensitive, redact_text


def _serialize_sp_error(
    err: SpError,
    *,
    raw_inclusion: RawFieldInclusion,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "code": err.code,
        "message": redact_text(err.message),
    }
    if raw_inclusion == RawFieldInclusion.INCLUDE_RAW:
        out["raw"] = serialize_model(
            redact_sensitive(err.raw, _parent_key="errors"),
            raw_inclusion=raw_inclusion,
        )
    return out


def _serialize_sp_header(
    header: SpHeader,
    *,
    raw_inclusion: RawFieldInclusion,
) -> dict[str, Any]:
    redacted_csrf: str | None = REDACTED_PLACEHOLDER if header.csrf else header.csrf
    redacted_user: str | None = REDACTED_PLACEHOLDER if header.username else header.username
    out: dict[str, Any] = {
        "status": header.status.value,
        "auth_level": header.auth_level,
        "csrf": redacted_csrf,
        "server_change_id": header.server_change_id,
        "username": redacted_user,
        "destination_url": redact_text(header.destination_url) if header.destination_url else None,
        "login_url": redact_text(header.login_url) if header.login_url else None,
        "errors": [
            _serialize_sp_error(item, raw_inclusion=raw_inclusion) for item in header.errors
        ],
    }
    if raw_inclusion == RawFieldInclusion.INCLUDE_RAW:
        out["raw"] = serialize_model(
            redact_sensitive(header.raw),
            raw_inclusion=raw_inclusion,
        )
    return out


def serialize_model(
    value: Any,
    *,
    raw_inclusion: RawFieldInclusion = RawFieldInclusion.OMIT_RAW,
) -> Any:
    """Convert frozen domain models, Decimals, dates, and Enums into JSON-ready primitives."""
    if value is None:
        return None
    if isinstance(value, Enum):
        return serialize_model(value.value, raw_inclusion=raw_inclusion)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, Decimal):
        return format(value, "f") if value.is_finite() else None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, SpHeader):
        return _serialize_sp_header(value, raw_inclusion=raw_inclusion)
    if isinstance(value, SpError):
        return _serialize_sp_error(value, raw_inclusion=raw_inclusion)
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
