"""Policy-gated MCP server (`personal-capital-mcp`) for Empower Personal Dashboard."""

from __future__ import annotations

import argparse
import functools
import os
from datetime import date
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import TYPE_CHECKING, Any, ParamSpec, TypeVar

from personal_capital._typing import is_str_dict
from personal_capital.circuit_breaker import CircuitBreaker
from personal_capital.client import EmpowerClient
from personal_capital.discovery import scan_bundle_paths
from personal_capital.enums import (
    BalanceNature,
    CashflowDirection,
    CategoryKind,
    ConsolidationMode,
    EndpointSafety,
    MessageReadStatus,
    MutationPolicy,
    PacingProfile,
    RawFieldInclusion,
    RefreshDetailMode,
    SortOrder,
    SpendingInterval,
)
from personal_capital.exceptions import (
    EmpowerConfigurationError,
    EmpowerError,
    MutationBlockedError,
)
from personal_capital.routes import lookup_route, normalize_rpc_path, serialize_routes
from personal_capital.serialization import serialize_model
from personal_capital.session import (
    DEFAULT_CIRCUIT_PATH,
    SessionStore,
    resolve_default_session_path,
)
from personal_capital.telemetry import redact_text

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from mcp.server import MCPServer

_POLICY_RANK: dict[MutationPolicy, int] = {
    MutationPolicy.READ_ONLY: 0,
    MutationPolicy.DRY_RUN: 1,
    MutationPolicy.LIVE_WRITE: 2,
}


_P = ParamSpec("_P")
_R = TypeVar("_R")


def _load_mcp_classes() -> tuple[Any, type[Exception]]:
    try:
        from mcp.server import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
    except ImportError as exc:
        raise EmpowerConfigurationError(
            "Optional MCP dependency is not installed. Run `uv sync --extra mcp`."
        ) from exc
    return MCPServer, ToolError


def _parse_iso_date(raw: str, *, field_name: str) -> date:
    cleaned = raw.strip()
    if len(cleaned) != 10:
        raise EmpowerConfigurationError(
            f"{field_name} must be an ISO-8601 YYYY-MM-DD date string, got {raw!r}."
        )
    try:
        return date.fromisoformat(cleaned)
    except ValueError as exc:
        raise EmpowerConfigurationError(
            f"{field_name} must be an ISO-8601 YYYY-MM-DD date string, got {raw!r}."
        ) from exc


def _parse_decimal(raw: str, *, field_name: str) -> Decimal:
    cleaned = raw.strip().replace(",", "")
    if not cleaned:
        raise EmpowerConfigurationError(f"{field_name} must be a finite decimal string.")
    try:
        val = Decimal(cleaned)
    except InvalidOperation as exc:
        raise EmpowerConfigurationError(
            f"{field_name} must be a finite decimal string, got {raw!r}."
        ) from exc
    if not val.is_finite():
        raise EmpowerConfigurationError(
            f"{field_name} must be a finite decimal string, got {raw!r}."
        )
    return val


def _resolve_requested_write_policy(
    execution_mode: str,
    *,
    max_policy: MutationPolicy,
    endpoint_hint: str,
) -> MutationPolicy:
    norm = execution_mode.strip().lower()
    if norm not in (MutationPolicy.DRY_RUN.value, MutationPolicy.LIVE_WRITE.value):
        raise EmpowerConfigurationError(
            f"execution_mode must be 'dry_run' or 'live_write', got {execution_mode!r}."
        )
    requested = MutationPolicy(norm)
    if _POLICY_RANK[requested] > _POLICY_RANK[max_policy]:
        raise MutationBlockedError(
            f"MCP server caps mutations at {max_policy.value!r}; requested {requested.value!r}.",
            endpoint=endpoint_hint,
            safety=EndpointSafety.DASHBOARD_MUTATION,
            policy=max_policy,
        )
    return requested


def _serialize_dict(value: Any) -> dict[str, Any]:
    converted = serialize_model(value, raw_inclusion=RawFieldInclusion.OMIT_RAW)
    if is_str_dict(converted):
        return dict(converted)
    return {"items": converted}


def create_mcp_server(
    *,
    client_factory: Callable[[MutationPolicy], EmpowerClient] | None = None,
    max_mutation_policy: MutationPolicy = MutationPolicy.DRY_RUN,
    session_path: Path | None = None,
    circuit_state_path: Path = DEFAULT_CIRCUIT_PATH,
    pacing_profile: PacingProfile = PacingProfile.STEALTH,
) -> MCPServer[Any]:
    """Create the policy-gated `personal-capital` MCPServer instance."""
    mcp_cls, tool_error_cls = _load_mcp_classes()
    server: MCPServer[Any] = mcp_cls("personal-capital")

    def _register_tool(fn: Callable[_P, _R]) -> Callable[_P, _R]:
        @functools.wraps(fn)
        def _wrapped(*args: _P.args, **kwargs: _P.kwargs) -> _R:
            try:
                return fn(*args, **kwargs)
            except (EmpowerError, OSError, UnicodeDecodeError) as exc:
                raise tool_error_cls(redact_text(str(exc))) from exc

        server.tool()(_wrapped)
        return _wrapped

    def _open_client(policy: MutationPolicy) -> EmpowerClient:
        if client_factory is not None:
            return client_factory(policy)
        return EmpowerClient.from_cached_session(
            session_path=session_path,
            circuit_state_path=circuit_state_path,
            mutation_policy=policy,
            pacing_profile=pacing_profile,
        )

    @_register_tool
    def list_cataloged_routes(domain: str = "") -> list[dict[str, str]]:
        """List cataloged Empower Personal Dashboard RPC routes and safety tiers."""
        return serialize_routes(domain or None)

    @_register_tool
    def discover_spa_routes(bundle_paths: list[str]) -> dict[str, Any]:
        """Offline-scan local SPA JS/HAR bundle paths and diff against `ROUTE_CATALOG`."""
        report = scan_bundle_paths([Path(p) for p in bundle_paths])
        return report.to_dict()

    @_register_tool
    def get_session_status() -> dict[str, Any]:
        """Inspect cached local session metadata and anti-bot circuit breaker state."""
        resolved_sess = (
            session_path.expanduser()
            if session_path is not None
            else resolve_default_session_path()
        )
        store = SessionStore(resolved_sess)
        cached = store.load_or_none_on_invalid()
        snap = CircuitBreaker(state_path=circuit_state_path.expanduser()).snapshot()
        return {
            "session_path": str(store.path),
            "session_status": "present" if cached is not None else "missing",
            "cookie_count": len(cached.cookies) if cached is not None else 0,
            "base_url": cached.base_url if cached is not None else "",
            "circuit_state": snap.state.value,
            "circuit_reason": snap.reason.value,
            "max_mutation_policy": max_mutation_policy.value,
        }

    @_register_tool
    def list_accounts() -> dict[str, Any]:
        """Fetch linked and manual Empower accounts plus net-worth totals."""
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(client.accounts.list_accounts())

    @_register_tool
    def get_net_worth_history(start_date: str, end_date: str) -> dict[str, Any]:
        """Fetch daily net-worth trajectory between `start_date` and `end_date` (YYYY-MM-DD)."""
        s_dt = _parse_iso_date(start_date, field_name="start_date")
        e_dt = _parse_iso_date(end_date, field_name="end_date")
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(client.histories.get_net_worth(s_dt, e_dt))

    @_register_tool
    def get_account_balances_history(
        start_date: str,
        end_date: str,
        account_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Fetch daily per-account balances with interpolation/stale precision annotations."""
        s_dt = _parse_iso_date(start_date, field_name="start_date")
        e_dt = _parse_iso_date(end_date, field_name="end_date")
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(
                client.histories.get_account_balances(s_dt, e_dt, account_ids=account_ids)
            )

    @_register_tool
    def list_holdings(
        account_ids: list[int] | None = None,
        consolidation: str = "per_account",
    ) -> dict[str, Any]:
        """Fetch investment holdings (`consolidation`: 'per_account' or 'consolidated')."""
        mode = ConsolidationMode(consolidation.strip().lower())
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(
                client.investments.list_holdings(account_ids=account_ids, consolidation=mode)
            )

    @_register_tool
    def get_investment_performance(
        start_date: str,
        end_date: str,
        account_ids: list[int],
    ) -> dict[str, Any]:
        """Fetch cumulative investment return, benchmarks, and per-account performance summaries."""
        s_dt = _parse_iso_date(start_date, field_name="start_date")
        e_dt = _parse_iso_date(end_date, field_name="end_date")
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(
                client.investments.get_performance(s_dt, e_dt, account_ids=account_ids)
            )

    @_register_tool
    def get_quotes(
        start_date: str,
        end_date: str,
        account_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Fetch You-Index vs S&P 500 comparison curve and market quotes."""
        s_dt = _parse_iso_date(start_date, field_name="start_date")
        e_dt = _parse_iso_date(end_date, field_name="end_date")
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(
                client.investments.get_quotes(s_dt, e_dt, account_ids=account_ids)
            )

    @_register_tool
    def list_transactions(
        start_date: str,
        end_date: str,
        account_ids: list[int] | None = None,
        sort_order: str = "descending",
    ) -> dict[str, Any]:
        """Fetch account and investment transactions across `start_date..end_date`."""
        s_dt = _parse_iso_date(start_date, field_name="start_date")
        e_dt = _parse_iso_date(end_date, field_name="end_date")
        order = SortOrder(sort_order.strip().lower())
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(
                client.transactions.list_transactions(
                    s_dt,
                    e_dt,
                    account_ids=account_ids,
                    sort_order=order,
                )
            )

    @_register_tool
    def list_categories() -> dict[str, Any]:
        """Fetch system and custom transaction categories."""
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(client.categories.list_categories())

    @_register_tool
    def list_tags() -> dict[str, Any]:
        """Fetch custom user transaction tags."""
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(client.tags.list_tags())

    @_register_tool
    def get_spending_and_savings_summary(start_date: str, end_date: str) -> dict[str, Any]:
        """Fetch spending vs budget intervals, savings target, and read-only recent transfers."""
        s_dt = _parse_iso_date(start_date, field_name="start_date")
        e_dt = _parse_iso_date(end_date, field_name="end_date")
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return {
                "spending": serialize_model(client.cashflow.get_user_spending(s_dt, e_dt)),
                "savings_target": serialize_model(client.cashflow.get_savings_target()),
                "recent_transfers": serialize_model(client.cashflow.list_recent_transfers()),
            }

    @_register_tool
    def get_planners_summary() -> dict[str, Any]:
        """Fetch retirement plans, retirement goals, and financial planner overview."""
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return {
                "retirement_plans": serialize_model(client.planners.list_retirement_plans()),
                "retirement_goals": serialize_model(client.planners.list_retirement_goals()),
                "financial_planner": serialize_model(client.planners.get_financial_planner()),
            }

    @_register_tool
    def get_profile_summary() -> dict[str, Any]:
        """Fetch user profile, household persons, bound devices, and inbox messages."""
        with _open_client(MutationPolicy.READ_ONLY) as client:
            return {
                "profile": serialize_model(client.profile.get_user_profile()),
                "persons": serialize_model(client.profile.list_persons()),
                "bound_devices": serialize_model(client.profile.list_bound_devices()),
                "messages": serialize_model(client.profile.list_messages()),
            }

    @_register_tool
    def manage_tag(
        action: str,
        name: str = "",
        tag_id: int = 0,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Create, update, or delete a custom tag (`action`: 'create' | 'update' | 'delete')."""
        act = action.strip().lower()
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/transactiontag/addTag",
        )
        with _open_client(policy) as client:
            if act == "create":
                return _serialize_dict(client.tags.create_tag(name))
            if act == "update":
                return _serialize_dict(client.tags.update_tag(tag_id, name=name))
            if act == "delete":
                return _serialize_dict(client.tags.delete_tag(tag_id))
        raise EmpowerConfigurationError(
            f"Unknown tag action {action!r}; expected 'create', 'update', or 'delete'."
        )

    @_register_tool
    def manage_category(
        action: str,
        name: str = "",
        kind: str = "expense",
        category_id: int = 0,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Create, update, or delete a custom category (`action`: 'create'|'update'|'delete')."""
        act = action.strip().lower()
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/transactioncategory/addCategory",
        )
        cat_kind = CategoryKind(kind.strip().lower())
        with _open_client(policy) as client:
            if act == "create":
                return _serialize_dict(client.categories.create_category(name, kind=cat_kind))
            if act == "update":
                return _serialize_dict(
                    client.categories.update_category(category_id, name=name, kind=cat_kind)
                )
            if act == "delete":
                return _serialize_dict(client.categories.delete_category(category_id))
        raise EmpowerConfigurationError(
            f"Unknown category action {action!r}; expected 'create', 'update', or 'delete'."
        )

    @_register_tool
    def update_transaction(
        user_transaction_id: int,
        category_id: int | None = None,
        description: str | None = None,
        merchant: str | None = None,
        tags: list[str] | None = None,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Recategorize, rename, or re-tag an existing transaction (`dry_run` by default)."""
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/transaction/updateUserTransaction2",
        )
        with _open_client(policy) as client:
            return _serialize_dict(
                client.transactions.update_transaction(
                    user_transaction_id,
                    category_id=category_id,
                    description=description,
                    merchant=merchant,
                    tags=tags,
                )
            )

    @_register_tool
    def create_manual_transaction(
        user_account_id: int,
        transaction_date: str,
        amount: str,
        description: str,
        direction: str = "outflow",
        category_id: int | None = None,
        merchant: str = "",
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Create a manual transaction on an account (`dry_run` by default)."""
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/transaction/createUserTransaction",
        )
        tx_date = _parse_iso_date(transaction_date, field_name="transaction_date")
        tx_amt = _parse_decimal(amount, field_name="amount")
        tx_dir = CashflowDirection(direction.strip().lower())
        with _open_client(policy) as client:
            return _serialize_dict(
                client.transactions.create_manual_transaction(
                    user_account_id=user_account_id,
                    transaction_date=tx_date,
                    amount=tx_amt,
                    description=description,
                    category_id=category_id,
                    merchant=merchant,
                    direction=tx_dir,
                )
            )

    @_register_tool
    def refresh_accounts(
        account_ids: list[int] | None = None,
        detail_mode: str = "standard",
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Trigger institution aggregation refresh (`dry_run` by default)."""
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/newaccount/refreshAccounts",
        )
        mode = RefreshDetailMode(detail_mode.strip().lower())
        with _open_client(policy) as client:
            return _serialize_dict(
                client.accounts.refresh_accounts(account_ids=account_ids, detail_mode=mode)
            )

    @_register_tool
    def manage_manual_account(
        action: str,
        name: str = "",
        account_type: str = "CASH",
        balance: str = "0",
        nature: str = "asset",
        user_account_id: int = 0,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Create, update, close, reopen, or remove a manual account (`dry_run` by default)."""
        act = action.strip().lower()
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/newaccount/createAccounts2",
        )
        with _open_client(policy) as client:
            if act == "create":
                bal = _parse_decimal(balance, field_name="balance")
                nat = BalanceNature(nature.strip().lower())
                return _serialize_dict(
                    client.accounts.create_manual_account(
                        name=name,
                        account_type=account_type,
                        balance=bal,
                        nature=nat,
                    )
                )
            if act == "update":
                bal_opt = _parse_decimal(balance, field_name="balance") if balance.strip() else None
                name_opt = name if name.strip() else None
                return _serialize_dict(
                    client.accounts.update_manual_account(
                        user_account_id,
                        balance=bal_opt,
                        name=name_opt,
                    )
                )
            if act == "close":
                return _serialize_dict(client.accounts.close_account(user_account_id))
            if act == "reopen":
                return _serialize_dict(client.accounts.reopen_account(user_account_id))
            if act == "remove":
                return _serialize_dict(client.accounts.remove_manual_accounts([user_account_id]))
        raise EmpowerConfigurationError(
            f"Unknown manual account action {action!r}; expected 'create', 'update', 'close', "
            "'reopen', or 'remove'."
        )

    @_register_tool
    def manage_manual_holding(
        action: str,
        user_account_id: int,
        ticker: str = "",
        description: str = "",
        quantity: str = "0",
        price: str = "0",
        cost_basis: str | None = None,
        holding_id: str = "",
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Add, update, set_cash, or remove a manual holding (`dry_run` by default)."""
        act = action.strip().lower()
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/account/addHolding",
        )
        basis_dec = (
            _parse_decimal(cost_basis, field_name="cost_basis")
            if cost_basis is not None and cost_basis.strip()
            else None
        )
        with _open_client(policy) as client:
            if act == "add":
                return _serialize_dict(
                    client.investments.add_manual_holding(
                        user_account_id=user_account_id,
                        ticker=ticker,
                        description=description,
                        quantity=_parse_decimal(quantity, field_name="quantity"),
                        price=_parse_decimal(price, field_name="price"),
                        cost_basis=basis_dec,
                    )
                )
            if act == "update":
                return _serialize_dict(
                    client.investments.update_manual_holding(
                        user_account_id=user_account_id,
                        ticker=ticker,
                        description=description,
                        quantity=_parse_decimal(quantity, field_name="quantity"),
                        price=_parse_decimal(price, field_name="price"),
                        cost_basis=basis_dec,
                        holding_id=holding_id,
                    )
                )
            if act == "set_cash":
                return _serialize_dict(
                    client.investments.update_manual_cash_balance(
                        user_account_id=user_account_id,
                        cash_amount=_parse_decimal(quantity, field_name="quantity"),
                    )
                )
            if act == "remove":
                return _serialize_dict(
                    client.investments.remove_manual_holding(
                        user_account_id=user_account_id,
                        holding_id=holding_id,
                        ticker=ticker,
                    )
                )
        raise EmpowerConfigurationError(
            f"Unknown manual holding action {action!r}; expected 'add', 'update', 'set_cash', "
            "or 'remove'."
        )

    @_register_tool
    def set_budget_or_savings_target(
        target_kind: str,
        amount: str,
        interval: str = "MONTH",
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Configure spending budget or savings target (`target_kind`: 'spending'|'savings')."""
        kind = target_kind.strip().lower()
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/account/setTargetSpending",
        )
        amt = _parse_decimal(amount, field_name="amount")
        with _open_client(policy) as client:
            if kind == "spending":
                iv = SpendingInterval(interval.strip().upper())
                return _serialize_dict(client.cashflow.set_target_spending(amt, interval=iv))
            if kind == "savings":
                return _serialize_dict(client.cashflow.set_target_saving(amt))
        raise EmpowerConfigurationError(
            f"Unknown target_kind {target_kind!r}; expected 'spending' or 'savings'."
        )

    @_register_tool
    def mark_messages_read_status(
        message_ids: list[str],
        read_status: str = "viewed",
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Mark inbox messages as 'viewed' or 'unread' (`dry_run` by default)."""
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/message/updateUserMessages",
        )
        status = MessageReadStatus(read_status.strip().lower())
        with _open_client(policy) as client:
            return _serialize_dict(client.profile.update_messages(message_ids, read_status=status))

    @_register_tool
    def call_cataloged_rpc(
        endpoint: str,
        payload: dict[str, Any] | None = None,
        execution_mode: str = "read_only",
    ) -> dict[str, Any]:
        """Invoke any cataloged read or dashboard-mutation RPC (blocks real-money transfers)."""
        canonical = normalize_rpc_path(endpoint)
        spec = lookup_route(canonical)
        if spec is not None and spec.safety == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT:
            raise MutationBlockedError(
                f"Endpoint {canonical} is classified as FORBIDDEN_MONEY_MOVEMENT and cannot run.",
                endpoint=canonical,
                safety=EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
                policy=max_mutation_policy,
            )
        norm_mode = execution_mode.strip().lower()
        policy = (
            MutationPolicy.READ_ONLY
            if norm_mode == MutationPolicy.READ_ONLY.value
            else _resolve_requested_write_policy(
                norm_mode,
                max_policy=max_mutation_policy,
                endpoint_hint=canonical,
            )
        )
        with _open_client(policy) as client:
            return _serialize_dict(client.raw_call(canonical, payload))

    return server


def main(argv: Sequence[str] | None = None) -> None:
    """CLI entrypoint for `personal-capital-mcp`."""
    env_policy = os.environ.get("EMPOWER_MCP_MUTATION_POLICY", MutationPolicy.DRY_RUN.value)
    parser = argparse.ArgumentParser(
        prog="personal-capital-mcp",
        description="Policy-gated MCP server for Empower Personal Dashboard",
    )
    parser.add_argument(
        "--mutation-policy",
        choices=[p.value for p in MutationPolicy],
        default=env_policy,
        help="Maximum mutation policy permitted by MCP write tools (default: dry_run)",
    )
    parser.add_argument(
        "--session",
        type=Path,
        default=None,
        help="Path to cached 0600 session JSON file",
    )
    parser.add_argument(
        "--circuit-file",
        type=Path,
        default=DEFAULT_CIRCUIT_PATH,
        help="Path to persistent anti-bot circuit breaker JSON file",
    )
    parser.add_argument(
        "--pacing",
        choices=[PacingProfile.STEALTH.value, PacingProfile.INTERACTIVE.value],
        default=PacingProfile.STEALTH.value,
        help="Live request pacing profile (default: stealth)",
    )
    args = parser.parse_args(argv)
    server = create_mcp_server(
        max_mutation_policy=MutationPolicy(str(args.mutation_policy)),
        session_path=args.session,
        circuit_state_path=args.circuit_file,
        pacing_profile=PacingProfile(str(args.pacing)),
    )
    server.run()


if __name__ == "__main__":
    main()
