"""Transaction category and tag taxonomy domain services (read + CRUD mutations)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from personal_capital.domain._validation import (
    require_enum_member,
    require_non_empty_text,
    require_positive_int,
)
from personal_capital.enums import CategoryKind
from personal_capital.exceptions import EmpowerConfigurationError, EmpowerError
from personal_capital.models.mutations import MutationReceipt, build_mutation_receipt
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


def _encode_category_kind(kind: CategoryKind) -> str:
    validated = require_enum_member(kind, CategoryKind, field_name="kind")
    if validated == CategoryKind.UNCATEGORIZED:
        raise EmpowerConfigurationError(
            "Custom categories require CategoryKind.EXPENSE, INCOME, or TRANSFER."
        )
    return validated.value.upper()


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
        valid_id = require_positive_int(category_id, field_name="category_id")
        for cat in self.list_categories():
            if cat.category_id == valid_id:
                return cat
        raise CategoryNotFoundError(f"No transaction category found with categoryId={valid_id}.")

    def get_category_by_name(self, name: str) -> TransactionCategory:
        """Locate one category by case-insensitive exact name."""
        target = require_non_empty_text(name, field_name="name").lower()
        for cat in self.list_categories():
            if cat.name.lower() == target:
                return cat
        raise CategoryNotFoundError(f"No transaction category found with name={name.strip()!r}.")

    def create_category(
        self,
        name: str,
        *,
        kind: CategoryKind = CategoryKind.EXPENSE,
    ) -> MutationReceipt:
        """Create a custom transaction category (`/transactioncategory/addCategory`)."""
        clean_name = require_non_empty_text(name, field_name="name")
        wire_type = _encode_category_kind(kind)
        env = self._rpc.call(
            "/transactioncategory/addCategory",
            {
                "name": clean_name,
                "type": wire_type,
                "isEditable": "true",
                "isCustom": "true",
            },
        )
        return build_mutation_receipt(env)

    def update_category(
        self,
        category_id: int,
        *,
        name: str,
        kind: CategoryKind | None = None,
    ) -> MutationReceipt:
        """Rename or reclassify a custom category (`/transactioncategory/updateCategory`)."""
        valid_id = require_positive_int(category_id, field_name="category_id")
        clean_name = require_non_empty_text(name, field_name="name")
        payload: dict[str, str] = {
            "transactionCategoryId": str(valid_id),
            "name": clean_name,
        }
        if kind is not None:
            payload["type"] = _encode_category_kind(kind)
        env = self._rpc.call("/transactioncategory/updateCategory", payload)
        return build_mutation_receipt(env)

    def delete_category(self, category_id: int) -> MutationReceipt:
        """Delete a custom transaction category (`/transactioncategory/removeCategory`)."""
        valid_id = require_positive_int(category_id, field_name="category_id")
        env = self._rpc.call(
            "/transactioncategory/removeCategory",
            {"transactionCategoryId": str(valid_id)},
        )
        return build_mutation_receipt(env)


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
        valid_id = require_positive_int(tag_id, field_name="tag_id")
        for tag in self.list_tags():
            if tag.tag_id == valid_id:
                return tag
        raise TagNotFoundError(f"No transaction tag found with tagId={valid_id}.")

    def get_tag_by_name(self, name: str) -> TransactionTag:
        """Locate one tag by case-insensitive exact name."""
        target = require_non_empty_text(name, field_name="name").lower()
        for tag in self.list_tags():
            if tag.name.lower() == target:
                return tag
        raise TagNotFoundError(f"No transaction tag found with name={name.strip()!r}.")

    def create_tag(self, name: str) -> MutationReceipt:
        """Create a custom transaction tag (`/transactiontag/addTag`)."""
        clean_name = require_non_empty_text(name, field_name="name")
        env = self._rpc.call(
            "/transactiontag/addTag",
            {"tagName": clean_name, "tag": clean_name, "name": clean_name},
        )
        return build_mutation_receipt(env)

    def update_tag(self, tag_id: int, *, name: str) -> MutationReceipt:
        """Rename a custom transaction tag (`/transactiontag/updateTag`)."""
        valid_id = require_positive_int(tag_id, field_name="tag_id")
        clean_name = require_non_empty_text(name, field_name="name")
        env = self._rpc.call(
            "/transactiontag/updateTag",
            {
                "tagId": str(valid_id),
                "tagName": clean_name,
                "tag": clean_name,
                "name": clean_name,
            },
        )
        return build_mutation_receipt(env)

    def delete_tag(self, tag_id: int) -> MutationReceipt:
        """Delete a custom transaction tag (`/transactiontag/removeTag`)."""
        valid_id = require_positive_int(tag_id, field_name="tag_id")
        env = self._rpc.call("/transactiontag/removeTag", {"tagId": str(valid_id)})
        return build_mutation_receipt(env)
