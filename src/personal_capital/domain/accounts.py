"""Accounts domain service (read operations; mutations added in M5)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from personal_capital.exceptions import EmpowerError
from personal_capital.models.accounts import (
    Account,
    AccountsSnapshot,
    AccountTypeSpec,
    BillReminder,
    parse_account_types,
    parse_accounts_snapshot,
    parse_bill_reminders,
)

if TYPE_CHECKING:
    from personal_capital.rpc import RpcClient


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
        snapshot = self.list_accounts()
        for acct in snapshot.accounts:
            if acct.user_account_id == user_account_id:
                return acct
        raise AccountNotFoundError(f"No account found with userAccountId={user_account_id}.")

    def get_account_by_name(self, name: str) -> Account:
        """Locate one account by exact display name."""
        target = name.strip()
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
        return self._rpc.call("/search/searchSites", {"searchTerm": query.strip()}).data

    def get_popular_sites(self) -> dict[str, Any]:
        """Fetch popular financial institutions (`/search/getPopularSites`)."""
        return self._rpc.call("/search/getPopularSites").data
