"""Transaction category and tag taxonomy domain services (read operations; mutations in M4)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from personal_capital.exceptions import EmpowerError
from personal_capital.models.transactions import (
    TransactionCategory,
    TransactionTag,
    parse_categories,
    parse_tags,
)

if TYPE_CHECKING:
    from personal_capital.rpc import RpcClient


class CategoryNotFoundError(EmpowerError):
    """Raised when a category lookup by ID or exact name finds no matching category."""


class TagNotFoundError(EmpowerError):
    """Raised when a tag lookup by ID or exact name finds no matching tag."""


class CategoriesService:
    """High-level interface to Empower transaction category endpoints."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def list_categories(self) -> tuple[TransactionCategory, ...]:
        """Fetch system and custom transaction categories (`/transactioncategory/getCategories`)."""
        env = self._rpc.call("/transactioncategory/getCategories")
        source: dict[str, object] | list[object] = list(env.items) if env.items else env.data
        return parse_categories(source)

    def get_category_by_id(self, category_id: int) -> TransactionCategory:
        """Locate one category by its numerical `category_id`."""
        for cat in self.list_categories():
            if cat.category_id == category_id:
                return cat
        raise CategoryNotFoundError(f"No transaction category found with categoryId={category_id}.")

    def get_category_by_name(self, name: str) -> TransactionCategory:
        """Locate one category by case-insensitive exact name."""
        target = name.strip().lower()
        for cat in self.list_categories():
            if cat.name.lower() == target:
                return cat
        raise CategoryNotFoundError(f"No transaction category found with name={name.strip()!r}.")


class TagsService:
    """High-level interface to Empower custom transaction tag endpoints."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def list_tags(self) -> tuple[TransactionTag, ...]:
        """Fetch all user-defined transaction tags (`/transactiontag/getTags`)."""
        env = self._rpc.call("/transactiontag/getTags")
        source: dict[str, object] | list[object] = list(env.items) if env.items else env.data
        return parse_tags(source)

    def get_tag_by_id(self, tag_id: int) -> TransactionTag:
        """Locate one tag by its numerical `tag_id`."""
        for tag in self.list_tags():
            if tag.tag_id == tag_id:
                return tag
        raise TagNotFoundError(f"No transaction tag found with tagId={tag_id}.")

    def get_tag_by_name(self, name: str) -> TransactionTag:
        """Locate one tag by case-insensitive exact name."""
        target = name.strip().lower()
        for tag in self.list_tags():
            if tag.name.lower() == target:
                return tag
        raise TagNotFoundError(f"No transaction tag found with name={name.strip()!r}.")
