"""Historical net worth and daily per-account balance trajectory domain service."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import encode_account_ids, validate_date_range
from personal_capital.models.histories import (
    AccountBalancesHistoryResult,
    NetWorthHistoryResult,
    parse_account_balances_history,
    parse_net_worth_history,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from datetime import date

    from personal_capital.rpc import RpcClient


class HistoriesService:
    """High-level interface to Empower daily net worth and account balance series."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def get_net_worth(self, start_date: date, end_date: date) -> NetWorthHistoryResult:
        """Fetch daily net worth history and category breakdown (`/account/getHistories`)."""
        validate_date_range(start_date, end_date)
        env = self._rpc.call(
            "/account/getHistories",
            {
                "startDate": start_date.isoformat(),
                "endDate": end_date.isoformat(),
                "interval": "DAY",
                "types": '["networth"]',
                "includeNetworthCategoryDetails": "true",
            },
        )
        return parse_net_worth_history(env.data)

    def get_account_balances(
        self,
        start_date: date,
        end_date: date,
        *,
        account_ids: Sequence[int] | None = None,
    ) -> AccountBalancesHistoryResult:
        """Fetch daily account balance trajectories across all or selected accounts.

        Requests `["balances","networth"]` together because Empower omits bank and
        credit-card balances when `["balances"]` is requested alone.
        """
        validate_date_range(start_date, end_date)
        payload: dict[str, str] = {
            "startDate": start_date.isoformat(),
            "endDate": end_date.isoformat(),
            "interval": "DAY",
            "types": '["balances","networth"]',
            "includeNetworthCategoryDetails": "true",
        }
        if account_ids:
            payload["userAccountIds"] = encode_account_ids(account_ids)
        env = self._rpc.call("/account/getHistories", payload)
        return parse_account_balances_history(env.data)

    def get_networth_histories_direct(
        self,
        start_date: date,
        end_date: date,
    ) -> dict[str, Any]:
        """Call `/account/getNetworthHistories` directly for raw dashboard series data."""
        validate_date_range(start_date, end_date)
        return self._rpc.call(
            "/account/getNetworthHistories",
            {
                "startDate": start_date.isoformat(),
                "endDate": end_date.isoformat(),
            },
        ).data
