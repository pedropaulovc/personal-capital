"""Policy-gated MCP server (`personal-capital-mcp`) for Empower Personal Dashboard."""

from __future__ import annotations

import argparse
import contextlib
import functools
import inspect
import json
import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from opentelemetry import trace

from personal_capital._typing import is_obj_list, is_str_dict
from personal_capital.auth.flows import resolve_credentials
from personal_capital.circuit_breaker import CircuitBreaker
from personal_capital.client import EmpowerClient
from personal_capital.discovery import scan_bundle_paths
from personal_capital.domain._validation import (
    parse_enum_string,
    parse_finite_decimal_string,
    parse_iso_date_string,
    parse_split_spec_mapping,
    validate_date_range,
    validate_mutation_mapping,
)
from personal_capital.enums import (
    BalanceNature,
    CashflowDirection,
    CategoryKind,
    ConsolidationMode,
    EmptyMappingPolicy,
    EndpointSafety,
    McpTransport,
    MessageReadStatus,
    MutationPolicy,
    PacingProfile,
    RawFieldInclusion,
    RefreshDetailMode,
    SortOrder,
    SpendingInterval,
    TransportKind,
    UnknownRoutePolicy,
)
from personal_capital.exceptions import (
    EmpowerConfigurationError,
    EmpowerError,
    MutationBlockedError,
)
from personal_capital.mcp_cloudflare import run_over_cloudflare
from personal_capital.otel import (
    CollectorProbe,
    FirstExportFailureOnly,
    configure_otlp_export,
)
from personal_capital.pacing import PacingController
from personal_capital.routes import RouteSpec, lookup_route, normalize_rpc_path, serialize_routes
from personal_capital.serialization import serialize_model
from personal_capital.session import DEFAULT_CIRCUIT_PATH, SessionStore
from personal_capital.telemetry import (
    build_telemetry,
    record_span_error,
    redact_sensitive,
    redact_text,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence
    from decimal import Decimal

    from mcp.server import MCPServer

    from personal_capital.models.mutations import TransactionSplitSpec

logger = logging.getLogger(__name__)

_MAX_LOGGED_ARGS_CHARS = 500

_POLICY_RANK: dict[MutationPolicy, int] = {
    MutationPolicy.READ_ONLY: 0,
    MutationPolicy.DRY_RUN: 1,
    MutationPolicy.LIVE_WRITE: 2,
}

_CUSTOM_CATEGORY_KINDS: tuple[CategoryKind, ...] = (
    CategoryKind.EXPENSE,
    CategoryKind.INCOME,
    CategoryKind.TRANSFER,
)

_RESTRICTED_MCP_SERVICE_PREFIXES: tuple[str, ...] = (
    "/auth/",
    "/credential/",
    "/delegate/",
    "/fastlink/",
    "/login/",
    "/plaid/",
    "/totp/",
)


def _load_mcp_classes() -> tuple[Any, type[Exception]]:
    try:
        from mcp.server import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
    except ImportError as exc:
        raise EmpowerConfigurationError(
            "Optional MCP dependency is not installed. Run `uv sync --extra mcp`."
        ) from exc
    return MCPServer, ToolError


def _inspect_session_store(store: SessionStore) -> tuple[Any, str, str]:
    try:
        cached = store.load()
        if cached is not None:
            return cached, "present", ""
        if store.path.exists():
            return (
                None,
                "invalid",
                "Session file exists on disk but could not be loaded as a valid v1 session.",
            )
        return None, "missing", ""
    except (EmpowerConfigurationError, OSError) as exc:
        return None, "invalid", redact_text(str(exc))


def _require_decimal_arg(raw: str | None, *, field_name: str, action: str) -> Decimal:
    if raw is None:
        raise EmpowerConfigurationError(f"{field_name} is required when action={action!r}.")
    return parse_finite_decimal_string(raw, field_name=field_name)


def _parse_custom_category_kind(raw: str) -> CategoryKind:
    needle = raw.strip().lower()
    for candidate in _CUSTOM_CATEGORY_KINDS:
        if candidate.value == needle:
            return candidate
    allowed = ", ".join(repr(k.value) for k in _CUSTOM_CATEGORY_KINDS)
    raise EmpowerConfigurationError(f"Invalid kind {raw!r}; expected one of: {allowed}.")


def _check_mcp_cataloged_route_allowed(
    canonical: str,
    spec: RouteSpec | None,
    *,
    max_policy: MutationPolicy,
) -> None:
    if spec is None:
        raise MutationBlockedError(
            f"Endpoint {canonical} is not in ROUTE_CATALOG and cannot run via MCP.",
            endpoint=canonical,
            safety=EndpointSafety.DASHBOARD_MUTATION,
            policy=max_policy,
        )
    if spec.safety not in (EndpointSafety.READ, EndpointSafety.DASHBOARD_MUTATION):
        raise MutationBlockedError(
            f"Endpoint {canonical} is classified as {spec.safety.name} and cannot run via MCP.",
            endpoint=canonical,
            safety=spec.safety,
            policy=max_policy,
        )
    lower_path = canonical.lower()
    if (
        spec.domain == "auth"
        or lower_path.startswith(_RESTRICTED_MCP_SERVICE_PREFIXES)
        or "credential" in lower_path
        or "totp" in lower_path
    ):
        raise MutationBlockedError(
            f"Endpoint {canonical} accesses authentication or credential secrets and is blocked.",
            endpoint=canonical,
            safety=EndpointSafety.AUTH_FLOW,
            policy=max_policy,
        )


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


def _parse_mcp_split_specs(raw_splits: list[dict[str, Any]] | None) -> list[TransactionSplitSpec]:
    if not raw_splits:
        raise EmpowerConfigurationError("splits must be a non-empty list when action='split'.")
    return [parse_split_spec_mapping(entry) for entry in raw_splits]


def _serialize_dict(value: Any) -> dict[str, Any]:
    converted = serialize_model(value, raw_inclusion=RawFieldInclusion.OMIT_RAW)
    if is_str_dict(converted):
        return dict(converted)
    return {"items": converted}


def _describe_tool_args(args: dict[str, Any]) -> str:
    """Render tool arguments as redacted single-line JSON of bounded length."""
    text = json.dumps(redact_sensitive(args), default=str, ensure_ascii=False)
    if len(text) <= _MAX_LOGGED_ARGS_CHARS:
        return text
    return f"{text[:_MAX_LOGGED_ARGS_CHARS]}... ({len(text)} chars)"


def _describe_tool_result(result: object) -> str:
    """Summarize a tool result by its list sizes, without logging financial data."""
    if is_obj_list(result):
        return f" items={len(result)}"
    if not is_str_dict(result):
        return ""
    return "".join(f" {key}={len(val)}" for key, val in result.items() if is_obj_list(val))


def create_mcp_server(
    *,
    client_factory: Callable[[MutationPolicy], EmpowerClient] | None = None,
    max_mutation_policy: MutationPolicy = MutationPolicy.DRY_RUN,
    session_path: Path | None = None,
    circuit_state_path: Path = DEFAULT_CIRCUIT_PATH,
    pacing_profile: PacingProfile = PacingProfile.STEALTH,
) -> MCPServer[Any]:
    """Create the policy-gated `personal-capital` MCPServer instance."""
    if client_factory is None and pacing_profile == PacingProfile.OFF:
        raise EmpowerConfigurationError(
            "PacingProfile.OFF is forbidden for live Empower MCP sessions."
        )
    from personal_capital import __version__

    mcp_cls, tool_error_cls = _load_mcp_classes()
    from mcp.types import ToolAnnotations

    server: MCPServer[Any] = mcp_cls(
        "personal-capital",
        title="Personal Capital",
        description=(
            "Accounts, holdings, transactions, budgets, and planning data "
            "from Empower Personal Dashboard."
        ),
        website_url="https://github.com/pedropaulovc/personal-capital",
        version=__version__,
    )

    shared_telemetry = build_telemetry()
    effective_profile = (
        pacing_profile if pacing_profile != PacingProfile.OFF else PacingProfile.STEALTH
    )
    shared_pacing = PacingController(
        effective_profile,
        transport_kind=TransportKind.CURL_CFFI,
        telemetry=shared_telemetry,
    )
    shared_breaker = CircuitBreaker(
        state_path=circuit_state_path.expanduser(),
        telemetry=shared_telemetry,
    )
    client_lock = threading.RLock()
    credentials = resolve_credentials(dotenv_path=Path(".env"))

    def _register_tool[**P, R](fn: Callable[P, R]) -> Callable[P, R]:
        signature = inspect.signature(fn)

        @functools.wraps(fn)
        def _wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
            tool = fn.__name__
            described_args = _describe_tool_args(signature.bind(*args, **kwargs).arguments)
            logger.info(
                "tool %s started args=%s",
                tool,
                described_args,
                extra={"gen_ai.tool.name": tool, "pc.tool.arguments": described_args},
            )
            started = time.perf_counter()

            def _finish(level: int, outcome: str, detail: str) -> None:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                attributes = {"gen_ai.tool.name": tool, "pc.outcome": outcome}
                shared_telemetry.tool_calls.add(1, attributes=attributes)
                shared_telemetry.tool_duration_ms.record(elapsed_ms, attributes=attributes)
                logger.log(
                    level,
                    "tool %s %s in %.0f ms%s",
                    tool,
                    outcome,
                    elapsed_ms,
                    detail,
                    extra={**attributes, "pc.duration_ms": elapsed_ms},
                )

            try:
                result = fn(*args, **kwargs)
            except Exception as exc:
                message = redact_text(str(exc))
                # The MCP SDK marks its span failed but leaves out the reason.
                record_span_error(trace.get_current_span(), exc)
                _finish(logging.ERROR, "failed", f": [{type(exc).__name__}] {message}")
                if isinstance(exc, (EmpowerError, OSError, UnicodeDecodeError)):
                    raise tool_error_cls(message) from exc
                raise
            _finish(logging.INFO, "ok", _describe_tool_result(result))
            return result

        can_write = "execution_mode" in signature.parameters
        annotations = ToolAnnotations(read_only_hint=not can_write, destructive_hint=can_write)
        server.tool(annotations=annotations)(_wrapped)
        return _wrapped

    @contextlib.contextmanager
    def _client_session(
        policy: MutationPolicy,
        *,
        unknown_route_policy: UnknownRoutePolicy = UnknownRoutePolicy.TREAT_AS_DASHBOARD_MUTATION,
    ) -> Generator[EmpowerClient]:
        with client_lock:
            if client_factory is not None:
                with client_factory(policy) as injected_client:
                    yield injected_client
                return

            client = EmpowerClient.from_cached_session(
                session_path=session_path,
                circuit_breaker=shared_breaker,
                mutation_policy=policy,
                unknown_route_policy=unknown_route_policy,
                pacing=shared_pacing,
                telemetry=shared_telemetry,
            )
            client.auth.enable_session_refresh(credentials)
            with client:
                try:
                    yield client
                finally:
                    try:
                        client.auth.persist_if_rotated()
                    except OSError as exc:
                        shared_telemetry.rpc_requests.add(
                            1,
                            attributes={"pc.outcome": "session_persist_error"},
                        )
                        sys.stderr.write(
                            f"Warning: failed persisting MCP session: {redact_text(str(exc))}\n"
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
        store = SessionStore(session_path)
        cached, session_status, session_error = _inspect_session_store(store)
        snap = shared_breaker.snapshot()
        return {
            "session_path": str(store.path),
            "session_status": session_status,
            "session_error": session_error,
            "cookie_count": len(cached.cookies) if cached is not None else 0,
            "base_url": cached.base_url if cached is not None else "",
            "circuit_state": snap.state.value,
            "circuit_reason": snap.reason.value,
            "max_mutation_policy": max_mutation_policy.value,
        }

    @_register_tool
    def list_accounts() -> dict[str, Any]:
        """Fetch linked and manual Empower accounts plus net-worth totals."""
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(client.accounts.list_accounts())

    @_register_tool
    def get_net_worth_history(start_date: str, end_date: str) -> dict[str, Any]:
        """Fetch daily net-worth trajectory between `start_date` and `end_date` (YYYY-MM-DD)."""
        s_dt = parse_iso_date_string(start_date, field_name="start_date")
        e_dt = parse_iso_date_string(end_date, field_name="end_date")
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(client.histories.get_net_worth(s_dt, e_dt))

    @_register_tool
    def get_account_balances_history(
        start_date: str,
        end_date: str,
        account_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Fetch daily per-account balances with interpolation/stale precision annotations."""
        s_dt = parse_iso_date_string(start_date, field_name="start_date")
        e_dt = parse_iso_date_string(end_date, field_name="end_date")
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(
                client.histories.get_account_balances(s_dt, e_dt, account_ids=account_ids)
            )

    @_register_tool
    def list_holdings(
        account_ids: list[int] | None = None,
        consolidation: str = "per_account",
    ) -> dict[str, Any]:
        """Fetch investment holdings (`consolidation`: 'per_account' or 'consolidated')."""
        mode = parse_enum_string(consolidation, ConsolidationMode, field_name="consolidation")
        with _client_session(MutationPolicy.READ_ONLY) as client:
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
        s_dt = parse_iso_date_string(start_date, field_name="start_date")
        e_dt = parse_iso_date_string(end_date, field_name="end_date")
        with _client_session(MutationPolicy.READ_ONLY) as client:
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
        s_dt = parse_iso_date_string(start_date, field_name="start_date")
        e_dt = parse_iso_date_string(end_date, field_name="end_date")
        with _client_session(MutationPolicy.READ_ONLY) as client:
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
        s_dt = parse_iso_date_string(start_date, field_name="start_date")
        e_dt = parse_iso_date_string(end_date, field_name="end_date")
        order = parse_enum_string(sort_order, SortOrder, field_name="sort_order")
        with _client_session(MutationPolicy.READ_ONLY) as client:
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
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(client.categories.list_categories())

    @_register_tool
    def list_tags() -> dict[str, Any]:
        """Fetch custom user transaction tags."""
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(client.tags.list_tags())

    @_register_tool
    def list_recurring_transactions() -> dict[str, Any]:
        """Fetch detected or scheduled recurring transactions."""
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return _serialize_dict(client.transactions.list_recurring_transactions())

    @_register_tool
    def get_budgets_summary() -> dict[str, Any]:
        """Fetch monthly user budget and per-category spending budgets."""
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return {
                "user_budget": serialize_model(client.cashflow.get_user_budget()),
                "category_budgets": serialize_model(client.cashflow.list_category_budgets()),
            }

    @_register_tool
    def get_emergency_fund_and_debt(
        start_date: str = "",
        end_date: str = "",
    ) -> dict[str, Any]:
        """Fetch dedicated Emergency Fund goal and debt management breakdown."""
        s_dt = (
            parse_iso_date_string(start_date, field_name="start_date")
            if start_date.strip()
            else None
        )
        e_dt = parse_iso_date_string(end_date, field_name="end_date") if end_date.strip() else None
        if (s_dt is None) != (e_dt is None):
            raise EmpowerConfigurationError(
                "get_emergency_fund_and_debt requires either both start_date and end_date "
                "or neither."
            )
        if s_dt is not None and e_dt is not None:
            validate_date_range(s_dt, e_dt)
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return {
                "emergency_fund": serialize_model(client.planners.get_emergency_fund()),
                "debt_info": serialize_model(
                    client.planners.get_user_debt_info(start_date=s_dt, end_date=e_dt)
                ),
            }

    @_register_tool
    def get_spending_and_savings_summary(start_date: str, end_date: str) -> dict[str, Any]:
        """Fetch spending vs budget intervals, savings target, and read-only recent transfers."""
        s_dt = parse_iso_date_string(start_date, field_name="start_date")
        e_dt = parse_iso_date_string(end_date, field_name="end_date")
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return {
                "spending": serialize_model(client.cashflow.get_user_spending(s_dt, e_dt)),
                "savings_target": serialize_model(client.cashflow.get_savings_target()),
                "recent_transfers": serialize_model(client.cashflow.list_recent_transfers()),
            }

    @_register_tool
    def get_planners_summary() -> dict[str, Any]:
        """Fetch retirement plans, retirement goals, and financial planner overview."""
        with _client_session(MutationPolicy.READ_ONLY) as client:
            return {
                "retirement_plans": serialize_model(client.planners.list_retirement_plans()),
                "retirement_goals": serialize_model(client.planners.list_retirement_goals()),
                "financial_planner": serialize_model(client.planners.get_financial_planner()),
            }

    @_register_tool
    def get_profile_summary() -> dict[str, Any]:
        """Fetch user profile, household persons, bound devices, and inbox messages."""
        with _client_session(MutationPolicy.READ_ONLY) as client:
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
        if act not in ("create", "update", "delete"):
            raise EmpowerConfigurationError(
                f"Unknown tag action {action!r}; expected 'create', 'update', or 'delete'."
            )
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/transactiontag/addTag",
        )
        with _client_session(policy) as client:
            if act == "create":
                return _serialize_dict(client.tags.create_tag(name))
            if act == "update":
                return _serialize_dict(client.tags.update_tag(tag_id, name=name))
            return _serialize_dict(client.tags.delete_tag(tag_id))

    @_register_tool
    def manage_category(
        action: str,
        name: str = "",
        kind: str | None = None,
        category_id: int = 0,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Create, update, or delete a custom category (`action`: 'create'|'update'|'delete')."""
        act = action.strip().lower()
        if act not in ("create", "update", "delete"):
            raise EmpowerConfigurationError(
                f"Unknown category action {action!r}; expected 'create', 'update', or 'delete'."
            )
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/transactioncategory/addCategory",
        )
        create_kind = (
            _parse_custom_category_kind(kind)
            if act == "create" and kind is not None
            else CategoryKind.EXPENSE
        )
        update_kind = (
            _parse_custom_category_kind(kind) if act == "update" and kind is not None else None
        )
        with _client_session(policy) as client:
            if act == "create":
                return _serialize_dict(client.categories.create_category(name, kind=create_kind))
            if act == "update":
                return _serialize_dict(
                    client.categories.update_category(category_id, name=name, kind=update_kind)
                )
            return _serialize_dict(client.categories.delete_category(category_id))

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
        with _client_session(policy) as client:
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
    def bulk_update_transactions(
        user_transaction_ids: list[int],
        category_id: int | None = None,
        description: str | None = None,
        merchant: str | None = None,
        tags: list[str] | None = None,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Bulk-update category, description, merchant, or tags across multiple transactions."""
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/transaction/updateUserTransactions2",
        )
        with _client_session(policy) as client:
            return _serialize_dict(
                client.transactions.bulk_update_transactions(
                    user_transaction_ids,
                    category_id=category_id,
                    description=description,
                    merchant=merchant,
                    tags=tags,
                )
            )

    @_register_tool
    def split_transaction(
        user_transaction_id: int,
        splits: list[dict[str, Any]] | None = None,
        action: str = "split",
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Split or unsplit a transaction (`action`: 'split' | 'unsplit', `dry_run` by default)."""
        act = action.strip().lower()
        if act not in ("split", "unsplit"):
            raise EmpowerConfigurationError(
                f"Unknown split action {action!r}; expected 'split' or 'unsplit'."
            )
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/transaction/updateTransactionSplits",
        )
        if act == "unsplit":
            with _client_session(policy) as client:
                return _serialize_dict(client.transactions.unsplit_transaction(user_transaction_id))
        specs = _parse_mcp_split_specs(splits)
        with _client_session(policy) as client:
            return _serialize_dict(
                client.transactions.update_transaction_splits(user_transaction_id, specs)
            )

    @_register_tool
    def delete_recurring_transaction(
        recurring_transaction_id: str,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Delete a recurring transaction entry (`dry_run` by default)."""
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/recurringTransaction/deleteRecurringTransaction",
        )
        with _client_session(policy) as client:
            return _serialize_dict(
                client.transactions.delete_recurring_transaction(recurring_transaction_id)
            )

    @_register_tool
    def manage_category_budget(
        action: str,
        category_id: int | None = None,
        budget_id: str = "",
        amount: str | None = None,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Create, update, or delete a category budget (`action`: 'create'|'update'|'delete')."""
        act = action.strip().lower()
        if act not in ("create", "update", "delete"):
            raise EmpowerConfigurationError(
                f"Unknown category budget action {action!r}; expected 'create', 'update', "
                "or 'delete'."
            )
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/categoryBudget/addCategoryBudget",
        )
        if act == "create":
            if category_id is None:
                raise EmpowerConfigurationError("category_id is required when action='create'.")
            amt_dec = _require_decimal_arg(amount, field_name="amount", action="create")
            with _client_session(policy) as client:
                return _serialize_dict(
                    client.cashflow.add_category_budget(category_id=category_id, amount=amt_dec)
                )
        if act == "update":
            amt_dec = _require_decimal_arg(amount, field_name="amount", action="update")
            with _client_session(policy) as client:
                return _serialize_dict(
                    client.cashflow.update_category_budget(
                        budget_id,
                        amount=amt_dec,
                        category_id=category_id,
                    )
                )
        with _client_session(policy) as client:
            return _serialize_dict(client.cashflow.delete_category_budget(budget_id))

    @_register_tool
    def manage_user_budget(
        action: str,
        amount: str,
        user_budget_guid: str = "",
        account_ids: list[int] | None = None,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Create or update monthly user budget (`action`: 'create'|'update', `dry_run` default)."""
        act = action.strip().lower()
        if act not in ("create", "update"):
            raise EmpowerConfigurationError(
                f"Unknown user budget action {action!r}; expected 'create' or 'update'."
            )
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/userBudget/updateUserBudget",
        )
        amt_dec = parse_finite_decimal_string(amount, field_name="amount")
        with _client_session(policy) as client:
            if act == "create":
                return _serialize_dict(
                    client.cashflow.add_user_budget(amt_dec, account_ids=account_ids)
                )
            return _serialize_dict(
                client.cashflow.update_user_budget(
                    amt_dec,
                    user_budget_guid=user_budget_guid,
                    account_ids=account_ids,
                )
            )

    @_register_tool
    def save_emergency_fund(
        goal_amount: str,
        user_guid: str = "",
        goal_guid: str = "",
        linked_account_ids: list[int] | None = None,
        cash_user_account_id: int | None = None,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Save Emergency Fund goal configuration (`dry_run` by default)."""
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/emergencyFund/api/saveEmergencyFund",
        )
        amt_dec = parse_finite_decimal_string(goal_amount, field_name="goal_amount")
        with _client_session(policy) as client:
            return _serialize_dict(
                client.planners.save_emergency_fund(
                    goal_amount=amt_dec,
                    user_guid=user_guid,
                    goal_guid=goal_guid,
                    linked_account_ids=linked_account_ids,
                    cash_user_account_id=cash_user_account_id,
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
        tx_date = parse_iso_date_string(transaction_date, field_name="transaction_date")
        tx_amt = parse_finite_decimal_string(amount, field_name="amount")
        tx_dir = parse_enum_string(direction, CashflowDirection, field_name="direction")
        with _client_session(policy) as client:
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
        mode = parse_enum_string(detail_mode, RefreshDetailMode, field_name="detail_mode")
        with _client_session(policy) as client:
            return _serialize_dict(
                client.accounts.refresh_accounts(account_ids=account_ids, detail_mode=mode)
            )

    @_register_tool
    def manage_manual_account(
        action: str,
        name: str | None = None,
        account_type: str = "CASH",
        balance: str | None = None,
        nature: str = "asset",
        user_account_id: int = 0,
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Create, update, close, reopen, or remove a manual account (`dry_run` by default)."""
        act = action.strip().lower()
        if act not in ("create", "update", "close", "reopen", "remove"):
            raise EmpowerConfigurationError(
                f"Unknown manual account action {action!r}; expected 'create', 'update', "
                "'close', 'reopen', or 'remove'."
            )
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/newaccount/createAccounts2",
        )
        if act == "create":
            if name is None:
                raise EmpowerConfigurationError("name is required when action='create'.")
            create_bal = _require_decimal_arg(balance, field_name="balance", action="create")
            create_nat = parse_enum_string(nature, BalanceNature, field_name="nature")
            with _client_session(policy) as client:
                return _serialize_dict(
                    client.accounts.create_manual_account(
                        name=name,
                        account_type=account_type,
                        balance=create_bal,
                        nature=create_nat,
                    )
                )
        if act == "update":
            bal_opt = (
                parse_finite_decimal_string(balance, field_name="balance")
                if balance is not None
                else None
            )
            with _client_session(policy) as client:
                return _serialize_dict(
                    client.accounts.update_manual_account(
                        user_account_id,
                        balance=bal_opt,
                        name=name,
                    )
                )
        with _client_session(policy) as client:
            if act == "close":
                return _serialize_dict(client.accounts.close_account(user_account_id))
            if act == "reopen":
                return _serialize_dict(client.accounts.reopen_account(user_account_id))
            return _serialize_dict(client.accounts.remove_manual_accounts([user_account_id]))

    @_register_tool
    def manage_manual_holding(
        action: str,
        user_account_id: int,
        ticker: str = "",
        description: str = "",
        quantity: str | None = None,
        price: str | None = None,
        cash_amount: str | None = None,
        cost_basis: str | None = None,
        holding_id: str = "",
        execution_mode: str = "dry_run",
    ) -> dict[str, Any]:
        """Add, update, set_cash (`cash_amount`), or remove a manual holding (`dry_run` default)."""
        act = action.strip().lower()
        if act not in ("add", "update", "set_cash", "remove"):
            raise EmpowerConfigurationError(
                f"Unknown manual holding action {action!r}; expected 'add', 'update', "
                "'set_cash', or 'remove'."
            )
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/account/addHolding",
        )
        if act in ("add", "update"):
            qty_dec = _require_decimal_arg(quantity, field_name="quantity", action=act)
            price_dec = _require_decimal_arg(price, field_name="price", action=act)
            basis_dec = (
                parse_finite_decimal_string(cost_basis, field_name="cost_basis")
                if cost_basis is not None
                else None
            )
            with _client_session(policy) as client:
                if act == "add":
                    return _serialize_dict(
                        client.investments.add_manual_holding(
                            user_account_id=user_account_id,
                            ticker=ticker,
                            description=description,
                            quantity=qty_dec,
                            price=price_dec,
                            cost_basis=basis_dec,
                        )
                    )
                return _serialize_dict(
                    client.investments.update_manual_holding(
                        user_account_id=user_account_id,
                        ticker=ticker,
                        description=description,
                        quantity=qty_dec,
                        price=price_dec,
                        cost_basis=basis_dec,
                        holding_id=holding_id,
                    )
                )
        if act == "set_cash":
            cash_dec = _require_decimal_arg(cash_amount, field_name="cash_amount", action=act)
            with _client_session(policy) as client:
                return _serialize_dict(
                    client.investments.update_manual_cash_balance(
                        user_account_id=user_account_id,
                        cash_amount=cash_dec,
                    )
                )
        with _client_session(policy) as client:
            return _serialize_dict(
                client.investments.remove_manual_holding(
                    user_account_id=user_account_id,
                    holding_id=holding_id,
                    ticker=ticker,
                )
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
        if kind not in ("spending", "savings"):
            raise EmpowerConfigurationError(
                f"Unknown target_kind {target_kind!r}; expected 'spending' or 'savings'."
            )
        policy = _resolve_requested_write_policy(
            execution_mode,
            max_policy=max_mutation_policy,
            endpoint_hint="/account/setTargetSpending",
        )
        amt = parse_finite_decimal_string(amount, field_name="amount")
        iv = (
            parse_enum_string(interval, SpendingInterval, field_name="interval")
            if kind == "spending"
            else SpendingInterval.MONTH
        )
        with _client_session(policy) as client:
            if kind == "spending":
                return _serialize_dict(client.cashflow.set_target_spending(amt, interval=iv))
            return _serialize_dict(client.cashflow.set_target_saving(amt))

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
        status = parse_enum_string(read_status, MessageReadStatus, field_name="read_status")
        with _client_session(policy) as client:
            return _serialize_dict(client.profile.update_messages(message_ids, read_status=status))

    @_register_tool
    def call_cataloged_rpc(
        endpoint: str,
        payload: dict[str, Any] | None = None,
        execution_mode: str = "read_only",
    ) -> dict[str, Any]:
        """Invoke any cataloged read or dashboard-mutation RPC (blocks auth/money/unknown)."""
        canonical = normalize_rpc_path(endpoint)
        spec = lookup_route(canonical, unknown_policy=UnknownRoutePolicy.BLOCK_UNCATALOGED)
        _check_mcp_cataloged_route_allowed(canonical, spec, max_policy=max_mutation_policy)
        cleaned_payload = (
            validate_mutation_mapping(
                payload,
                field_name="payload",
                empty_policy=EmptyMappingPolicy.ALLOW_EMPTY,
            )
            if payload is not None
            else None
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
        with _client_session(
            policy,
            unknown_route_policy=UnknownRoutePolicy.BLOCK_UNCATALOGED,
        ) as client:
            return _serialize_dict(client.raw_call(canonical, cleaned_payload))

    return server


def build_mcp_arg_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser for `personal-capital-mcp`."""
    parser = argparse.ArgumentParser(
        prog="personal-capital-mcp",
        description="Policy-gated MCP server for Empower Personal Dashboard",
    )
    parser.add_argument(
        "--transport",
        choices=[t.value for t in McpTransport],
        default=McpTransport.STDIO.value,
        help=(
            "stdio for local clients, or cloudflare to publish HTTPS on the public internet "
            "with Cloudflare Tunnel, protected by Cloudflare Access (default: stdio)"
        ),
    )
    parser.add_argument(
        "--mutation-policy",
        choices=[p.value for p in MutationPolicy],
        default=None,
        help=(
            "Maximum mutation policy permitted by MCP write tools "
            "(default: dry_run over stdio, live_write over cloudflare)"
        ),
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
    return parser


def resolve_mcp_cli_policy(
    parser: argparse.ArgumentParser,
    cli_policy: str | None,
    transport: McpTransport = McpTransport.STDIO,
) -> MutationPolicy:
    """Resolve and validate `--mutation-policy` or `EMPOWER_MCP_MUTATION_POLICY`."""
    if cli_policy is not None:
        return parse_enum_string(cli_policy, MutationPolicy, field_name="--mutation-policy")
    raw_env = os.environ.get("EMPOWER_MCP_MUTATION_POLICY", "").strip()
    if not raw_env and transport == McpTransport.CLOUDFLARE:
        return MutationPolicy.LIVE_WRITE
    if not raw_env:
        return MutationPolicy.DRY_RUN
    try:
        return parse_enum_string(
            raw_env,
            MutationPolicy,
            field_name="EMPOWER_MCP_MUTATION_POLICY",
        )
    except EmpowerConfigurationError as exc:
        parser.error(str(exc))


def main(argv: Sequence[str] | None = None) -> None:
    """CLI entrypoint for `personal-capital-mcp`."""
    parser = build_mcp_arg_parser()
    args = parser.parse_args(argv)
    transport = McpTransport(str(args.transport))
    resolved_policy = resolve_mcp_cli_policy(parser, args.mutation_policy, transport)
    server = create_mcp_server(
        max_mutation_policy=resolved_policy,
        session_path=args.session,
        circuit_state_path=args.circuit_file,
        pacing_profile=PacingProfile(str(args.pacing)),
    )
    if transport == McpTransport.STDIO:
        server.run()
        return
    try:
        run_over_cloudflare(server)
    except EmpowerConfigurationError as exc:
        parser.exit(1, f"{parser.prog}: error: {exc}\n")
    except KeyboardInterrupt:
        return


def run() -> None:
    """Process entrypoint: console logging and OTLP export around `main`."""
    # stdout carries the stdio protocol, so the console log is stderr.
    console = logging.StreamHandler(sys.stderr)
    console.addFilter(FirstExportFailureOnly())
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[console],
    )
    configure_otlp_export("personal-capital-mcp", probe=CollectorProbe.ASSUME_REACHABLE)
    main()


if __name__ == "__main__":
    run()
