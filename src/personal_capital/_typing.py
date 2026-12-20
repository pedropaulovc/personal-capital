"""Strict pyright TypeGuard and typed factory helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, TypeGuard

if TYPE_CHECKING:
    from decimal import Decimal


def is_str_dict(value: object) -> TypeGuard[dict[str, Any]]:
    """Narrow an arbitrary decoded JSON or runtime value to dict[str, Any]."""
    return isinstance(value, dict)


def is_obj_list(value: object) -> TypeGuard[list[Any]]:
    """Narrow an arbitrary decoded JSON or runtime value to list[Any]."""
    return isinstance(value, list)


def is_obj_tuple(value: object) -> TypeGuard[tuple[Any, ...]]:
    """Narrow an arbitrary runtime value to tuple[Any, ...]."""
    return isinstance(value, tuple)


def empty_str_dict() -> dict[str, str]:
    """Typed default_factory for dict[str, str] fields."""
    return {}


def empty_any_dict() -> dict[str, Any]:
    """Typed default_factory for dict[str, Any] fields."""
    return {}


def empty_decimal_dict() -> dict[str, Decimal]:
    """Typed default_factory for dict[str, Decimal] fields."""
    return {}
