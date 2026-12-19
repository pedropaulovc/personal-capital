"""Type-safe coercion and broker-feed text sanitization utilities for domain models."""

from __future__ import annotations

import math
import re
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any

from personal_capital._typing import is_obj_list, is_str_dict

_CONTROL_OR_REPLACEMENT_RE = re.compile(r"[\ufffd\x00-\x08\x0b\x0c\x0e-\x1f]")
_ASCII_EPOCH_RE = re.compile(r"^[+-]?[0-9]+$")
_UNIX_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=UTC)


def clean_text(value: object, *, default: str = "") -> str:
    """Strip broker-feed replacement characters (\\ufffd) and control bytes from text."""
    if not isinstance(value, str):
        return default
    cleaned = _CONTROL_OR_REPLACEMENT_RE.sub("", value).strip()
    return cleaned if cleaned else default


def first_present(mapping: dict[str, Any], *keys: str) -> Any:
    """Return the first non-None, non-blank-string value among `keys` (preserving 0 and 0.0)."""
    for key in keys:
        val = mapping.get(key)
        if val is None:
            continue
        if isinstance(val, str) and not val.strip():
            continue
        return val
    return None


def to_id_str(mapping: dict[str, Any], *keys: str) -> str:
    """Extract an identifier from candidate keys as a clean string, returning '' when absent."""
    raw = first_present(mapping, *keys)
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, str):
        return clean_text(raw)
    if isinstance(raw, int):
        return str(raw)
    if isinstance(raw, float) and math.isfinite(raw) and raw.is_integer():
        return str(int(raw))
    return ""


def to_optional_int(value: object) -> int | None:
    """Coerce an upstream JSON value to int, rejecting booleans and non-finite floats."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) and value.is_integer() else None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            return int(stripped)
        except ValueError:
            return None
    return None


def to_int(value: object, *, default: int = 0) -> int:
    """Coerce an upstream JSON value to int with a fallback default."""
    parsed = to_optional_int(value)
    return parsed if parsed is not None else default


def to_optional_decimal(value: object) -> Decimal | None:
    """Coerce an upstream number/string to finite Decimal, mapping 'NaN'/'Infinity'/bool to None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return Decimal(str(value))
    if isinstance(value, str):
        stripped = clean_text(value).replace(",", "")
        if not stripped:
            return None
        try:
            parsed = Decimal(stripped)
        except InvalidOperation:
            return None
        return parsed if parsed.is_finite() else None
    return None


def to_decimal(value: object, *, default: Decimal = Decimal(0)) -> Decimal:
    """Coerce an upstream number/string to finite Decimal with a fallback default."""
    parsed = to_optional_decimal(value)
    return parsed if parsed is not None else default


def _epoch_to_utc_datetime(raw_number: int | float) -> datetime | None:
    try:
        fval = float(raw_number)
    except OverflowError:
        return None
    if not math.isfinite(fval):
        return None
    epoch_sec = fval / 1000.0 if abs(fval) > 1e10 else fval
    try:
        return _UNIX_EPOCH_UTC + timedelta(seconds=epoch_sec)
    except (OverflowError, ValueError):
        return None


def to_optional_date(value: object) -> date | None:
    """Parse 'YYYY-MM-DD', ISO-8601 timestamp, or epoch-ms/sec (including pre-1970) into date."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return value.astimezone(UTC).date() if value.tzinfo is not None else value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, (int, float)):
        dt = _epoch_to_utc_datetime(value)
        return dt.date() if dt is not None else None
    if isinstance(value, str):
        stripped = clean_text(value)
        if not stripped:
            return None
        if _ASCII_EPOCH_RE.fullmatch(stripped):
            dt = _epoch_to_utc_datetime(int(stripped))
            return dt.date() if dt is not None else None
        date_prefix = stripped[:10]
        try:
            return date.fromisoformat(date_prefix)
        except ValueError:
            return None
    return None


def to_optional_datetime(value: object) -> datetime | None:
    """Parse epoch-milliseconds/seconds or ISO-8601 string into a UTC-aware datetime."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo is not None else value.replace(tzinfo=UTC)
    if isinstance(value, (int, float)):
        return _epoch_to_utc_datetime(value)
    if isinstance(value, str):
        stripped = clean_text(value)
        if not stripped:
            return None
        if _ASCII_EPOCH_RE.fullmatch(stripped):
            return _epoch_to_utc_datetime(int(stripped))
        normalized = stripped.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        return dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return None


def as_dict_list(value: object) -> list[dict[str, Any]]:
    """Extract only dict elements from a decoded JSON list."""
    if not is_obj_list(value):
        return []
    return [dict(item) for item in value if is_str_dict(item)]
