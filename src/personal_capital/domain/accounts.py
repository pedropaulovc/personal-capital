"""Accounts domain service (read + refresh, manual account CRUD, lifecycle, person assignments)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import (
    call_mapping_mutation,
    encode_non_empty_texts,
    encode_positive_ids,
    encode_wire_json,
    format_finite_decimal,
    require_enum_member,
    require_iso_date,
    require_non_empty_text,
    require_positive_int,
    validate_mutation_mapping,
)
from personal_capital.enums import BalanceNature, EmptyMappingPolicy, RefreshDetailMode
from personal_capital.exceptions import EmpowerConfigurationError, EmpowerError
from personal_capital.models.accounts import (
    Account,
    AccountsSnapshot,
    AccountTypeSpec,
    BillReminder,
    parse_account_types,
    parse_accounts_snapshot,
    parse_bill_reminders,
)
from personal_capital.models.mutations import MutationReceipt, build_mutation_receipt

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from datetime import date
    from decimal import Decimal

    from personal_capital.rpc import RpcClient

_CREATE_ACCOUNT_RESERVED: frozenset[str] = frozenset(
    {
        "name",
        "accountName",
        "accountType",
        "firmName",
        "balance",
        "currentBalance",
        "currency",
        "isAsset",
        "isCustom",
    }
)


class AccountNotFoundError(EmpowerError):
    """Raised when an account lookup by ID or exact name finds no matching account."""


class AccountsService:
    """High-level interface to Empower linked and manual account endpoints."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def list_accounts(self) -> AccountsSnapshot:
        """Fetch linked and manual accounts plus net worth summary (`/newaccount/getAccounts2`)."""
        env = self._rpc.call("/newaccount/getAccounts2")
        return parse_accounts_snapshot(env.data)

    def get_account_by_id(self, user_account_id: int) -> Account:
        """Locate one account by its numerical `userAccountId`."""
        valid_id = require_positive_int(user_account_id, field_name="user_account_id")
        snapshot = self.list_accounts()
        for acct in snapshot.accounts:
            if acct.user_account_id == valid_id:
                return acct
        raise AccountNotFoundError(f"No account found with userAccountId={valid_id}.")

    def get_account_by_name(self, name: str) -> Account:
        """Locate one account by exact display name."""
        target = require_non_empty_text(name, field_name="name")
        snapshot = self.list_accounts()
        for acct in snapshot.accounts:
            if acct.name == target:
                return acct
        raise AccountNotFoundError(f"No account found with name={target!r}.")

    def list_accounts_by_site(self) -> dict[str, Any]:
        """Fetch accounts grouped by linked institution site (`/newaccount/getAccountsBySite`)."""
        return self._rpc.call("/newaccount/getAccountsBySite").data

    def list_account_types(self) -> tuple[AccountTypeSpec, ...]:
        """Fetch supported custom/manual account types (`/account/getAccountTypes2`)."""
        env = self._rpc.call("/account/getAccountTypes2")
        return parse_account_types(env.data)

    def list_bill_reminders(self) -> tuple[BillReminder, ...]:
        """Fetch upcoming credit card and loan bill reminders (`/account/getBillReminders`)."""
        env = self._rpc.call("/account/getBillReminders")
        return parse_bill_reminders(env.data)

    def get_contribution_limits(self) -> dict[str, Any]:
        """Fetch retirement contribution limits (`/account/getAccountContributionLimits`)."""
        return self._rpc.call("/account/getAccountContributionLimits").data

    def get_person_accounts(self) -> dict[str, Any]:
        """Fetch household person-to-account mappings (`/newaccount/getPersonAccounts`)."""
        return self._rpc.call("/newaccount/getPersonAccounts").data

    def search_sites(self, query: str) -> dict[str, Any]:
        """Search supported financial institutions (`/search/searchSites`)."""
        clean_q = require_non_empty_text(query, field_name="query")
        return self._rpc.call("/search/searchSites", {"searchTerm": clean_q}).data

    def get_popular_sites(self) -> dict[str, Any]:
        """Fetch popular financial institutions (`/search/getPopularSites`)."""
        return self._rpc.call("/search/getPopularSites").data

    def refresh_accounts(
        self,
        *,
        account_ids: Sequence[int] | None = None,
        detail_mode: RefreshDetailMode = RefreshDetailMode.STANDARD,
    ) -> MutationReceipt:
        """Trigger institution aggregation refresh across all or selected accounts."""
        valid_mode = require_enum_member(detail_mode, RefreshDetailMode, field_name="detail_mode")
        endpoint = (
            "/newaccount/refreshAccountsWithExtendedDetails"
            if valid_mode == RefreshDetailMode.EXTENDED
            else "/newaccount/refreshAccounts"
        )
        payload: dict[str, str] = {}
        if account_ids is not None:
            payload["userAccountIds"] = encode_positive_ids(
                account_ids,
                field_name="account_ids",
                item_label="Account ID",
            )
        env = self._rpc.call(endpoint, payload or None)
        return build_mutation_receipt(env)

    def create_manual_account(
        self,
        *,
        name: str,
        account_type: str,
        balance: Decimal,
        nature: BalanceNature = BalanceNature.ASSET,
        firm_name: str = "Manual",
        currency: str = "USD",
        extra_fields: Mapping[str, Any] | None = None,
    ) -> MutationReceipt:
        """Create a manual cash, property, investment, or loan account."""
        clean_name = require_non_empty_text(name, field_name="name")
        clean_type = require_non_empty_text(account_type, field_name="account_type")
        valid_nature = require_enum_member(nature, BalanceNature, field_name="nature")
        bal_str = format_finite_decimal(balance, field_name="balance")
        acct_entry: dict[str, Any] = (
            validate_mutation_mapping(
                extra_fields,
                field_name="extra_fields",
                reserved_keys=_CREATE_ACCOUNT_RESERVED,
                empty_policy=EmptyMappingPolicy.ALLOW_EMPTY,
            )
            if extra_fields is not None
            else {}
        )
        acct_entry.update(
            {
                "name": clean_name,
                "accountName": clean_name,
                "accountType": clean_type,
                "firmName": firm_name.strip() or "Manual",
                "balance": bal_str,
                "currentBalance": bal_str,
                "currency": currency.strip().upper() or "USD",
                "isAsset": valid_nature == BalanceNature.ASSET,
                "isCustom": True,
            }
        )
        env = self._rpc.call(
            "/newaccount/createAccounts2",
            {"accounts": encode_wire_json([acct_entry], field_name="accounts")},
        )
        return build_mutation_receipt(env)

    def update_manual_account(
        self,
        user_account_id: int,
        *,
        balance: Decimal | None = None,
        name: str | None = None,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> MutationReceipt:
        """Update balance or properties of a manual account (`/newaccount/updateAccount`)."""
        valid_id = require_positive_int(user_account_id, field_name="user_account_id")
        reserved = {"userAccountId"}
        if balance is not None:
            reserved |= {"balance", "currentBalance"}
        if name is not None:
            reserved |= {"name", "accountName"}
        payload: dict[str, Any] = (
            validate_mutation_mapping(
                extra_fields,
                field_name="extra_fields",
                reserved_keys=frozenset(reserved),
                empty_policy=EmptyMappingPolicy.ALLOW_EMPTY,
            )
            if extra_fields is not None
            else {}
        )
        if balance is not None:
            bal_str = format_finite_decimal(balance, field_name="balance")
            payload["balance"] = bal_str
            payload["currentBalance"] = bal_str
        if name is not None:
            clean_name = require_non_empty_text(name, field_name="name")
            payload["name"] = clean_name
            payload["accountName"] = clean_name
        if not payload:
            raise EmpowerConfigurationError(
                "update_manual_account requires balance, name, or non-empty extra_fields."
            )
        payload["userAccountId"] = str(valid_id)
        env = self._rpc.call("/newaccount/updateAccount", payload)
        return build_mutation_receipt(env)

    def update_account_info(
        self,
        user_account_id: int,
        *,
        name: str | None = None,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> MutationReceipt:
        """Update account display metadata (`/account/updateAccountInfo`)."""
        valid_id = require_positive_int(user_account_id, field_name="user_account_id")
        reserved = frozenset({"userAccountId", "name"} if name is not None else {"userAccountId"})
        payload: dict[str, Any] = (
            validate_mutation_mapping(
                extra_fields,
                field_name="extra_fields",
                reserved_keys=reserved,
                empty_policy=EmptyMappingPolicy.ALLOW_EMPTY,
            )
            if extra_fields is not None
            else {}
        )
        if name is not None:
            payload["name"] = require_non_empty_text(name, field_name="name")
        if not payload:
            raise EmpowerConfigurationError(
                "update_account_info requires name or non-empty extra_fields."
            )
        payload["userAccountId"] = str(valid_id)
        env = self._rpc.call("/account/updateAccountInfo", payload)
        return build_mutation_receipt(env)

    def update_account_overrides(
        self,
        user_account_id: int,
        overrides: Mapping[str, Any],
    ) -> MutationReceipt:
        """Apply account display or classification overrides."""
        valid_id = require_positive_int(user_account_id, field_name="user_account_id")
        return call_mapping_mutation(
            self._rpc,
            "/newaccount/updateAccountOverrides",
            overrides,
            field_name="overrides",
            fixed_fields={"userAccountId": str(valid_id)},
        )

    def close_account(self, user_account_id: int) -> MutationReceipt:
        """Mark an account closed (`/newaccount/closeAccount`)."""
        valid_id = require_positive_int(user_account_id, field_name="user_account_id")
        env = self._rpc.call("/newaccount/closeAccount", {"userAccountId": str(valid_id)})
        return build_mutation_receipt(env)

    def reopen_account(self, user_account_id: int) -> MutationReceipt:
        """Reopen a closed account (`/newaccount/reopenAccount`)."""
        valid_id = require_positive_int(user_account_id, field_name="user_account_id")
        env = self._rpc.call("/newaccount/reopenAccount", {"userAccountId": str(valid_id)})
        return build_mutation_receipt(env)

    def remove_manual_accounts(self, account_ids: Sequence[int]) -> MutationReceipt:
        """Delete one or more manual accounts (`/newaccount/removeManualAccounts`)."""
        encoded = encode_positive_ids(account_ids, field_name="account_ids")
        env = self._rpc.call("/newaccount/removeManualAccounts", {"userAccountIds": encoded})
        return build_mutation_receipt(env)

    def _set_account_person_assignments(
        self,
        endpoint: str,
        *,
        account_ids: Sequence[int],
        person_ids: Sequence[str],
    ) -> MutationReceipt:
        encoded_accts = encode_positive_ids(account_ids, field_name="account_ids")
        encoded_persons = encode_non_empty_texts(person_ids, field_name="person_ids")
        env = self._rpc.call(
            endpoint,
            {"userAccountIds": encoded_accts, "personIds": encoded_persons},
        )
        return build_mutation_receipt(env)

    def assign_accounts_to_persons(
        self,
        *,
        account_ids: Sequence[int],
        person_ids: Sequence[str],
    ) -> MutationReceipt:
        """Assign accounts to household persons (`/newaccount/assignAccountsToPersons`)."""
        return self._set_account_person_assignments(
            "/newaccount/assignAccountsToPersons",
            account_ids=account_ids,
            person_ids=person_ids,
        )

    def unassign_accounts_from_persons(
        self,
        *,
        account_ids: Sequence[int],
        person_ids: Sequence[str],
    ) -> MutationReceipt:
        """Unassign accounts from household persons (`/newaccount/unassignAccountsFromPersons`)."""
        return self._set_account_person_assignments(
            "/newaccount/unassignAccountsFromPersons",
            account_ids=account_ids,
            person_ids=person_ids,
        )

    def update_bill_reminder(
        self,
        user_account_id: int,
        *,
        due_date: date | None = None,
        amount_due: Decimal | None = None,
    ) -> MutationReceipt:
        """Update a bill reminder schedule or amount (`/account/updateBillReminder`)."""
        valid_id = require_positive_int(user_account_id, field_name="user_account_id")
        payload: dict[str, str] = {"userAccountId": str(valid_id)}
        if due_date is not None:
            payload["paymentDueDate"] = require_iso_date(due_date, field_name="due_date")
        if amount_due is not None:
            payload["amountDue"] = format_finite_decimal(amount_due, field_name="amount_due")
        if len(payload) == 1:
            raise EmpowerConfigurationError("update_bill_reminder requires due_date or amount_due.")
        env = self._rpc.call("/account/updateBillReminder", payload)
        return build_mutation_receipt(env)
