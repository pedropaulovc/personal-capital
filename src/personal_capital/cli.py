"""CLI entrypoint for `personal_capital` (`pc`)."""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from personal_capital._typing import is_obj_list, is_str_dict
from personal_capital.auth import (
    AuthService,
    bootstrap_session_via_headed_playwright,
    import_session_from_curl,
    import_session_from_har,
    import_session_from_playwright_storage,
    resolve_credentials,
)
from personal_capital.circuit_breaker import CircuitBreaker
from personal_capital.client import EmpowerClient
from personal_capital.discovery import scan_bundle_paths
from personal_capital.domain._validation import (
    parse_finite_decimal_string,
    parse_iso_date_string,
    parse_split_spec_mapping,
    require_positive_int,
)
from personal_capital.enums import (
    AuthFlowKind,
    BalanceNature,
    BrowserChannel,
    CashflowDirection,
    CassetteMode,
    CategoryKind,
    CircuitTripReason,
    ConsolidationMode,
    MessageReadStatus,
    MutationPolicy,
    PacingProfile,
    PromptPolicy,
    RawFieldInclusion,
    RefreshDetailMode,
    SessionPersistence,
    SortOrder,
    SpendingInterval,
)
from personal_capital.exceptions import EmpowerConfigurationError, EmpowerError
from personal_capital.models.mutations import TransactionSplitSpec
from personal_capital.otel import CollectorProbe, configure_otlp_export
from personal_capital.pacing import PacingController
from personal_capital.routes import serialize_routes
from personal_capital.rpc import RpcClient
from personal_capital.scrubber import CassetteStore
from personal_capital.serialization import serialize_model
from personal_capital.session import (
    DEFAULT_CIRCUIT_PATH,
    SessionStore,
    resolve_default_session_path,
)
from personal_capital.telemetry import (
    TelemetryInstruments,
    build_telemetry,
    record_span_error,
    redact_text,
)
from personal_capital.transport.curl_cffi_transport import CurlCffiTransport
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence

logger = logging.getLogger(__name__)


def _emit_json(
    payload: Any,
    *,
    raw_inclusion: RawFieldInclusion = RawFieldInclusion.OMIT_RAW,
) -> None:
    serialized = serialize_model(payload, raw_inclusion=raw_inclusion)
    sys.stdout.write(json.dumps(serialized, indent=2) + "\n")


def _resolve_cli_mutation_policy(args: argparse.Namespace) -> MutationPolicy:
    if getattr(args, "live_write", False):
        return MutationPolicy.LIVE_WRITE
    if getattr(args, "dry_run", False):
        return MutationPolicy.DRY_RUN
    return MutationPolicy.READ_ONLY


def _resolve_raw_inclusion(args: argparse.Namespace) -> RawFieldInclusion:
    if getattr(args, "include_raw", False):
        return RawFieldInclusion.INCLUDE_RAW
    return RawFieldInclusion.OMIT_RAW


def _parse_raw_payload(args: argparse.Namespace) -> dict[str, Any] | None:
    merged: dict[str, Any] = {}
    raw_json_str: str | None = getattr(args, "data", None)
    if raw_json_str is not None:
        try:
            decoded: object = json.loads(raw_json_str)
        except json.JSONDecodeError as exc:
            raise EmpowerConfigurationError(f"Invalid --data JSON object: {exc}") from exc
        if not is_str_dict(decoded):
            raise EmpowerConfigurationError("--data must decode to a JSON object.")
        merged.update(decoded)

    kv_pairs: list[str] = list(getattr(args, "field", None) or [])
    for pair in kv_pairs:
        if "=" not in pair:
            raise EmpowerConfigurationError(f"Invalid --field {pair!r}; expected KEY=VALUE format.")
        k, v = pair.split("=", 1)
        clean_k = k.strip()
        if not clean_k:
            raise EmpowerConfigurationError(f"Invalid --field {pair!r}; empty key.")
        merged[clean_k] = v
    return merged or None


def _parse_cli_split_specs(args: argparse.Namespace) -> list[TransactionSplitSpec]:
    specs: list[TransactionSplitSpec] = []
    raw_json: str | None = getattr(args, "splits_json", None)
    if raw_json is not None:
        try:
            decoded: object = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise EmpowerConfigurationError(f"Invalid --splits-json: {exc}") from exc
        if not is_obj_list(decoded):
            raise EmpowerConfigurationError("--splits-json must decode to a JSON array.")
        for entry in decoded:
            specs.append(parse_split_spec_mapping(entry))

    for token in list(getattr(args, "item", None) or []):
        parts = token.split(":", 2)
        if len(parts) < 2:
            raise EmpowerConfigurationError(
                f"Invalid --item {token!r}; expected AMOUNT:CATEGORY_ID[:DESCRIPTION]."
            )
        amt = parse_finite_decimal_string(parts[0], field_name="split.amount")
        cat_token = parts[1].strip()
        if not cat_token.isascii() or not cat_token.isdigit():
            raise EmpowerConfigurationError(
                f"Invalid split category_id {parts[1]!r} in --item {token!r}; "
                "expected positive int."
            )
        cid = require_positive_int(int(cat_token), field_name="split.category_id")
        desc = parts[2] if len(parts) == 3 else ""
        specs.append(TransactionSplitSpec(amount=amt, category_id=cid, description=desc))

    if not specs:
        raise EmpowerConfigurationError(
            "transactions split requires at least one --item or --splits-json entry."
        )
    return specs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pc",
        description="Anti-bot-aware Empower Personal Dashboard (ira.empower-retirement.com) CLI",
    )
    parser.add_argument(
        "--session",
        type=Path,
        default=None,
        help="Path to session JSON file (default: ~/.personal-capital/session.json)",
    )
    parser.add_argument(
        "--circuit-file",
        type=Path,
        default=DEFAULT_CIRCUIT_PATH,
        help="Path to persistent anti-bot circuit breaker state file",
    )
    parser.add_argument(
        "--pacing",
        choices=[PacingProfile.STEALTH.value, PacingProfile.INTERACTIVE.value],
        default=PacingProfile.STEALTH.value,
        help="Anti-bot request pacing profile (default: stealth)",
    )
    parser.add_argument(
        "--include-raw",
        action="store_true",
        help="Include raw upstream spData dictionaries in JSON output",
    )

    write_grp = parser.add_mutually_exclusive_group()
    write_grp.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview mutation payloads with redacted tokens without sending network writes",
    )
    write_grp.add_argument(
        "--live-write",
        action="store_true",
        help="Permit live execution of non-money-movement dashboard mutations",
    )

    vcr_grp = parser.add_mutually_exclusive_group()
    vcr_grp.add_argument(
        "--record-cassettes",
        type=Path,
        default=None,
        help="Record PII-scrubbed JSON cassettes into directory (RECORD_ONCE mode)",
    )
    vcr_grp.add_argument(
        "--replay-cassettes",
        type=Path,
        default=None,
        help="Run 100%% offline from PII-scrubbed JSON cassettes in directory",
    )

    sub = parser.add_subparsers(dest="command")

    # --- routes & discover-routes ---
    routes_cmd = sub.add_parser("routes", help="List cataloged Empower RPC routes and safety tiers")
    routes_cmd.add_argument(
        "--domain",
        help="Filter routes by domain (e.g. accounts, transactions, investments, planners)",
    )

    disc_cmd = sub.add_parser(
        "discover-routes",
        help="Offline-scan downloaded SPA JS/HAR bundle files or directories against ROUTE_CATALOG",
    )
    disc_cmd.add_argument(
        "paths",
        nargs="+",
        type=Path,
        help="Local JS/HTML/HAR files or directories to scan",
    )

    # --- auth ---
    auth_cmd = sub.add_parser("auth", help="Manage Empower session bootstrap and circuit state")
    auth_cmd.set_defaults(_help_parser=auth_cmd)
    auth_sub = auth_cmd.add_subparsers(dest="auth_command")

    status_cmd = auth_sub.add_parser("status", help="Inspect cached session and circuit breaker")
    status_cmd.add_argument(
        "--verify",
        action="store_true",
        help="Make a single paced /login/querySession call to verify server-side validity",
    )

    curl_cmd = auth_sub.add_parser("import-curl", help="Import session from Copy-as-cURL snippet")
    curl_cmd.add_argument(
        "--file",
        type=Path,
        default=None,
        help="Read cURL snippet from file instead of stdin",
    )
    curl_cmd.add_argument(
        "--delete-source",
        action="store_true",
        help="Delete --file after successful session import",
    )

    har_cmd = auth_sub.add_parser("import-har", help="Import session from a browser HAR file")
    har_cmd.add_argument("har_path", type=Path, help="Path to exported .har file")

    pw_import_cmd = auth_sub.add_parser(
        "import-playwright",
        help="Import session from Playwright storageState JSON + window.csrf",
    )
    pw_import_cmd.add_argument("storage_path", type=Path, help="Path to storageState JSON")
    pw_import_cmd.add_argument("--csrf", required=True, help="Active window.csrf token")

    browser_cmd = auth_sub.add_parser(
        "browser",
        help="Launch persistent headed browser to complete login & 2FA interactively",
    )
    browser_cmd.add_argument(
        "--profile-dir",
        type=Path,
        default=None,
        help=(
            "Persistent Chromium profile directory "
            "(default: ~/.personal-capital/browser-profile/<channel>)"
        ),
    )
    browser_cmd.add_argument(
        "--channel",
        choices=[c.value for c in BrowserChannel],
        default=None,
        help=(
            "Browser channel to launch: auto (default: Chrome -> Edge -> Chromium), "
            "chrome, msedge, or chromium"
        ),
    )
    browser_cmd.add_argument(
        "--cdp-url",
        default=None,
        help="Attach to an already-running Chrome/Edge browser via CDP (e.g. http://localhost:9222)",
    )
    browser_cmd.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Maximum seconds to wait for login completion on /dashboard",
    )

    login_cmd = auth_sub.add_parser(
        "login",
        help="Authenticate via scripted MYERIRA or legacy flow using env or .env credentials",
    )
    login_cmd.add_argument(
        "--flow",
        choices=[f.value for f in AuthFlowKind],
        default=AuthFlowKind.AUTO.value,
        help="Authentication flow variant (default: auto)",
    )
    login_cmd.add_argument(
        "--dotenv",
        type=Path,
        default=Path(".env"),
        help="Path to .env file containing EMPOWER_USERNAME and EMPOWER_PASSWORD",
    )

    auth_sub.add_parser("keepalive", help="Send a single paced /login/keepalive heartbeat")
    auth_sub.add_parser("reset-circuit", help="Reset an open anti-bot circuit breaker")
    auth_sub.add_parser("logout", help="Delete local cached session file")

    # --- accounts ---
    accts_cmd = sub.add_parser("accounts", help="Read, refresh, and manage manual/linked accounts")
    accts_cmd.set_defaults(_help_parser=accts_cmd)
    accts_sub = accts_cmd.add_subparsers(dest="subcommand")
    accts_sub.add_parser("list", help="List accounts and net-worth totals")
    accts_sub.add_parser("types", help="List supported manual account types")
    accts_sub.add_parser("bills", help="List upcoming credit card and loan bill reminders")

    ref_cmd = accts_sub.add_parser("refresh", help="Trigger institution aggregation refresh")
    ref_cmd.add_argument("--account-id", type=int, action="append", default=None)
    ref_cmd.add_argument(
        "--mode",
        choices=[m.value for m in RefreshDetailMode],
        default=RefreshDetailMode.STANDARD.value,
    )

    mk_acct = accts_sub.add_parser("create-manual", help="Create a manual account")
    mk_acct.add_argument("--name", required=True)
    mk_acct.add_argument("--type", dest="account_type", default="CASH")
    mk_acct.add_argument("--balance", required=True)
    mk_acct.add_argument(
        "--nature",
        choices=[n.value for n in BalanceNature],
        default=BalanceNature.ASSET.value,
    )
    mk_acct.add_argument("--firm", default="Manual")

    up_acct = accts_sub.add_parser("update-manual", help="Update manual account name or balance")
    up_acct.add_argument("user_account_id", type=int)
    up_acct.add_argument("--balance", default=None)
    up_acct.add_argument("--name", default=None)

    cl_acct = accts_sub.add_parser("close", help="Mark an account closed")
    cl_acct.add_argument("user_account_id", type=int)
    ro_acct = accts_sub.add_parser("reopen", help="Reopen a closed account")
    ro_acct.add_argument("user_account_id", type=int)
    rm_acct = accts_sub.add_parser("remove-manual", help="Delete one or more manual accounts")
    rm_acct.add_argument("account_ids", nargs="+", type=int)

    # --- holdings ---
    hold_cmd = sub.add_parser(
        "holdings",
        help="Query positions, search securities, and edit manual holdings",
    )
    hold_cmd.set_defaults(_help_parser=hold_cmd)
    hold_sub = hold_cmd.add_subparsers(dest="subcommand")

    hl_list = hold_sub.add_parser("list", help="List investment holdings")
    hl_list.add_argument("--account-id", type=int, action="append", default=None)
    hl_list.add_argument(
        "--consolidation",
        choices=[c.value for c in ConsolidationMode],
        default=ConsolidationMode.PER_ACCOUNT.value,
    )

    hl_cls = hold_sub.add_parser("classified", help="List holdings with asset-class breakdown")
    hl_cls.add_argument("--account-id", type=int, action="append", default=None)

    hl_search = hold_sub.add_parser("search", help="Search securities by ticker or name")
    hl_search.add_argument("query")

    hl_add = hold_sub.add_parser("add-manual", help="Add a position to a manual portfolio")
    hl_add.add_argument("--account-id", type=int, required=True)
    hl_add.add_argument("--ticker", required=True)
    hl_add.add_argument("--description", required=True)
    hl_add.add_argument("--quantity", required=True)
    hl_add.add_argument("--price", required=True)
    hl_add.add_argument("--cost-basis", default=None)

    hl_upd = hold_sub.add_parser("update-manual", help="Update quantity/price on a manual position")
    hl_upd.add_argument("--account-id", type=int, required=True)
    hl_upd.add_argument("--ticker", required=True)
    hl_upd.add_argument("--quantity", required=True)
    hl_upd.add_argument("--price", required=True)
    hl_upd.add_argument("--holding-id", default="")
    hl_upd.add_argument("--description", default="")
    hl_upd.add_argument("--cost-basis", default=None)

    hl_cash = hold_sub.add_parser(
        "set-cash", help="Set cash balance on a manual investment portfolio"
    )
    hl_cash.add_argument("--account-id", type=int, required=True)
    hl_cash.add_argument("--amount", required=True)

    hl_rem = hold_sub.add_parser("remove-manual", help="Remove a manual holding")
    hl_rem.add_argument("--account-id", type=int, required=True)
    hl_rem.add_argument("--holding-id", default="")
    hl_rem.add_argument("--ticker", default="")

    # --- histories ---
    hist_cmd = sub.add_parser(
        "histories",
        help="Query daily net-worth, balance, performance, and quote series",
    )
    hist_cmd.set_defaults(_help_parser=hist_cmd)
    hist_sub = hist_cmd.add_subparsers(dest="subcommand")

    for h_name in ("net-worth", "balances", "performance", "quotes"):
        h_p = hist_sub.add_parser(h_name, help=f"Fetch {h_name} history")
        h_p.add_argument("--start", required=True, help="Start date (YYYY-MM-DD)")
        h_p.add_argument("--end", required=True, help="End date (YYYY-MM-DD)")
        if h_name != "net-worth":
            h_p.add_argument("--account-id", type=int, action="append", default=None)

    # --- transactions ---
    tx_cmd = sub.add_parser("transactions", help="Query and manage transactions")
    tx_cmd.set_defaults(_help_parser=tx_cmd)
    tx_sub = tx_cmd.add_subparsers(dest="subcommand")

    tx_list = tx_sub.add_parser("list", help="List transactions across a date range")
    tx_list.add_argument("--start", required=True, help="Start date (YYYY-MM-DD)")
    tx_list.add_argument("--end", required=True, help="End date (YYYY-MM-DD)")
    tx_list.add_argument("--account-id", type=int, action="append", default=None)
    tx_list.add_argument(
        "--sort",
        choices=[s.value for s in SortOrder],
        default=SortOrder.DESCENDING.value,
    )

    tx_mk = tx_sub.add_parser("create", help="Create a manual transaction")
    tx_mk.add_argument("--account-id", type=int, required=True)
    tx_mk.add_argument("--date", required=True, help="Transaction date (YYYY-MM-DD)")
    tx_mk.add_argument("--amount", required=True)
    tx_mk.add_argument("--description", required=True)
    tx_mk.add_argument("--category-id", type=int, default=None)
    tx_mk.add_argument("--merchant", default="")
    tx_mk.add_argument(
        "--direction",
        choices=[d.value for d in CashflowDirection],
        default=CashflowDirection.OUTFLOW.value,
    )

    tx_up = tx_sub.add_parser(
        "update", help="Update a transaction's category, description, or tags"
    )
    tx_up.add_argument("user_transaction_id", type=int)
    tx_up.add_argument("--category-id", type=int, default=None)
    tx_up.add_argument("--description", default=None)
    tx_up.add_argument("--merchant", default=None)
    tx_up.add_argument("--tag", action="append", default=None)

    tx_bulk = tx_sub.add_parser(
        "bulk-update",
        help="Bulk-update category, description, merchant, or tags across transactions",
    )
    tx_bulk.add_argument("user_transaction_ids", nargs="+", type=int)
    tx_bulk.add_argument("--category-id", type=int, default=None)
    tx_bulk.add_argument("--description", default=None)
    tx_bulk.add_argument("--merchant", default=None)
    tx_bulk.add_argument("--tag", action="append", default=None)

    tx_split = tx_sub.add_parser(
        "split",
        help="Split a transaction into categorized child allocations",
    )
    tx_split.add_argument("user_transaction_id", type=int)
    tx_split.add_argument(
        "--item",
        action="append",
        default=None,
        help="Child split in AMOUNT:CATEGORY_ID[:DESCRIPTION] format (repeatable)",
    )
    tx_split.add_argument(
        "--splits-json",
        default=None,
        help="JSON array of split objects [{amount, category_id, description, ...}]",
    )

    tx_unsplit = tx_sub.add_parser("unsplit", help="Clear all child splits from a transaction")
    tx_unsplit.add_argument("user_transaction_id", type=int)

    tx_rm = tx_sub.add_parser("cancel", help="Cancel a transaction")
    tx_rm.add_argument("user_transaction_id", type=int)

    tx_del_man = tx_sub.add_parser("delete-manual", help="Delete a manual user transaction")
    tx_del_man.add_argument("user_transaction_id", type=int)

    tx_sub.add_parser("recurring", help="List detected or scheduled recurring transactions")
    tx_del_rec = tx_sub.add_parser("delete-recurring", help="Delete a recurring transaction entry")
    tx_del_rec.add_argument("recurring_transaction_id")

    # --- categories ---
    cat_cmd = sub.add_parser("categories", help="List and manage custom transaction categories")
    cat_cmd.set_defaults(_help_parser=cat_cmd)
    cat_sub = cat_cmd.add_subparsers(dest="subcommand")
    cat_sub.add_parser("list", help="List system and custom categories")

    cat_mk = cat_sub.add_parser("create", help="Create a custom category")
    cat_mk.add_argument("name")
    cat_mk.add_argument(
        "--kind",
        choices=[
            CategoryKind.EXPENSE.value,
            CategoryKind.INCOME.value,
            CategoryKind.TRANSFER.value,
        ],
        default=CategoryKind.EXPENSE.value,
    )

    cat_up = cat_sub.add_parser("update", help="Rename or reclassify a custom category")
    cat_up.add_argument("category_id", type=int)
    cat_up.add_argument("--name", required=True)
    cat_up.add_argument(
        "--kind",
        choices=[
            CategoryKind.EXPENSE.value,
            CategoryKind.INCOME.value,
            CategoryKind.TRANSFER.value,
        ],
        default=None,
    )

    cat_rm = cat_sub.add_parser("delete", help="Delete a custom category")
    cat_rm.add_argument("category_id", type=int)

    # --- tags ---
    tag_cmd = sub.add_parser("tags", help="List and manage custom transaction tags")
    tag_cmd.set_defaults(_help_parser=tag_cmd)
    tag_sub = tag_cmd.add_subparsers(dest="subcommand")
    tag_sub.add_parser("list", help="List user-defined tags")

    tag_mk = tag_sub.add_parser("create", help="Create a custom tag")
    tag_mk.add_argument("name")

    tag_up = tag_sub.add_parser("update", help="Rename a custom tag")
    tag_up.add_argument("tag_id", type=int)
    tag_up.add_argument("--name", required=True)

    tag_rm = tag_sub.add_parser("delete", help="Delete a custom tag")
    tag_rm.add_argument("tag_id", type=int)

    # --- cashflow ---
    cf_cmd = sub.add_parser(
        "cashflow",
        help="Spending budgets, savings targets, and read-only transfers",
    )
    cf_cmd.set_defaults(_help_parser=cf_cmd)
    cf_sub = cf_cmd.add_subparsers(dest="subcommand")

    cf_sp = cf_sub.add_parser("spending", help="Fetch user spending vs budget summaries")
    cf_sp.add_argument("--start", required=True)
    cf_sp.add_argument("--end", required=True)

    cf_set_sp = cf_sub.add_parser("set-spending-target", help="Set spending budget target")
    cf_set_sp.add_argument("amount")
    cf_set_sp.add_argument(
        "--interval",
        choices=[iv.value for iv in SpendingInterval],
        default=SpendingInterval.MONTH.value,
    )

    cf_sub.add_parser("savings-target", help="Fetch configured savings target")
    cf_set_sv = cf_sub.add_parser("set-savings-target", help="Set savings target")
    cf_set_sv.add_argument("amount")

    cf_ann = cf_sub.add_parser("annual", help="Fetch annual cashflow summary")
    cf_ann.add_argument("--year", type=int, default=None)

    cf_sub.add_parser("transfers", help="List read-only transfer history")
    cf_sub.add_parser("user-budget", help="Fetch monthly user budget configuration")

    cf_set_ub = cf_sub.add_parser("set-user-budget", help="Create or update monthly user budget")
    cf_set_ub.add_argument("amount")
    cf_set_ub.add_argument("--budget-guid", default="")
    cf_set_ub.add_argument("--account-id", type=int, action="append", default=None)
    cf_set_ub.add_argument(
        "--create",
        action="store_true",
        help="Call addUserBudget instead of updateUserBudget",
    )

    cf_sub.add_parser("category-budgets", help="List per-category spending budgets")

    cf_add_cb = cf_sub.add_parser("add-category-budget", help="Create a per-category budget")
    cf_add_cb.add_argument("--category-id", type=int, required=True)
    cf_add_cb.add_argument("--amount", required=True)

    cf_upd_cb = cf_sub.add_parser("update-category-budget", help="Update a per-category budget")
    cf_upd_cb.add_argument("budget_id")
    cf_upd_cb.add_argument("--amount", required=True)
    cf_upd_cb.add_argument("--category-id", type=int, default=None)

    cf_del_cb = cf_sub.add_parser("delete-category-budget", help="Delete a per-category budget")
    cf_del_cb.add_argument("budget_id")

    # --- planners ---
    pl_cmd = sub.add_parser("planners", help="Retirement and financial planners")
    pl_cmd.set_defaults(_help_parser=pl_cmd)
    pl_sub = pl_cmd.add_subparsers(dest="subcommand")
    pl_sub.add_parser("overview", help="Fetch retirement planner overview")
    pl_sub.add_parser("plans", help="List saved retirement scenarios")
    pl_sub.add_parser("goals", help="List retirement goals")
    pl_sub.add_parser("financial", help="Fetch emergency fund and debt planner overview")

    pl_clone = pl_sub.add_parser("clone-plan", help="Clone an existing retirement scenario")
    pl_clone.add_argument("plan_id")
    pl_clone.add_argument("--name", default="")

    pl_del = pl_sub.add_parser("delete-plan", help="Delete a retirement scenario")
    pl_del.add_argument("plan_id")

    pl_sub.add_parser("emergency-fund", help="Fetch dedicated Emergency Fund goal")

    pl_save_ef = pl_sub.add_parser("save-emergency-fund", help="Save Emergency Fund goal target")
    pl_save_ef.add_argument("goal_amount")
    pl_save_ef.add_argument("--user-guid", default="")
    pl_save_ef.add_argument("--goal-guid", default="")
    pl_save_ef.add_argument("--account-id", type=int, action="append", default=None)
    pl_save_ef.add_argument("--cash-account-id", type=int, default=None)

    pl_debt = pl_sub.add_parser("debt-info", help="Fetch debt management overview")
    pl_debt.add_argument("--start", default=None, help="Optional start date (YYYY-MM-DD)")
    pl_debt.add_argument("--end", default=None, help="Optional end date (YYYY-MM-DD)")

    # --- profile ---
    pr_cmd = sub.add_parser(
        "profile",
        help="User profile, household persons, messages, and vault documents",
    )
    pr_cmd.set_defaults(_help_parser=pr_cmd)
    pr_sub = pr_cmd.add_subparsers(dest="subcommand")
    pr_sub.add_parser("me", help="Fetch user profile")
    pr_sub.add_parser("devices", help="List MFA-bound trusted devices")
    pr_sub.add_parser("persons", help="List household persons")
    pr_sub.add_parser("messages", help="List inbox notifications")
    pr_sub.add_parser("insights", help="List financial insights")
    pr_sub.add_parser("documents", help="List vault electronic documents")

    pr_mark = pr_sub.add_parser("mark-messages", help="Mark inbox messages viewed or unread")
    pr_mark.add_argument("message_ids", nargs="+")
    pr_mark.add_argument(
        "--status",
        choices=[s.value for s in MessageReadStatus],
        default=MessageReadStatus.VIEWED.value,
    )

    # --- raw ---
    raw_cmd = sub.add_parser(
        "raw", help="Invoke any cataloged or policy-permitted Empower RPC route"
    )
    raw_cmd.add_argument("endpoint", help="RPC path such as /newaccount/getAccounts2")
    raw_cmd.add_argument("--data", default=None, help="JSON object string of request fields")
    raw_cmd.add_argument(
        "--field",
        action="append",
        default=None,
        help="Individual KEY=VALUE form parameter (may be repeated)",
    )

    return parser


def _build_auth_service(
    args: argparse.Namespace,
    store: SessionStore,
    *,
    breaker: CircuitBreaker | None = None,
    telemetry: TelemetryInstruments | None = None,
) -> AuthService:
    resolved_telemetry = telemetry if telemetry is not None else build_telemetry()
    replay_dir: Path | None = args.replay_cassettes
    if replay_dir is not None:
        mem_store = SessionStore(persistence=SessionPersistence.MEMORY)
        replay_tr = ReplayTransport(
            mode=CassetteMode.REPLAY_ONLY,
            store=CassetteStore(replay_dir.expanduser()),
        )
        replay_rpc = RpcClient(replay_tr, telemetry=resolved_telemetry)
        return AuthService(replay_rpc, session_store=mem_store)

    live_transport = CurlCffiTransport()
    try:
        record_dir: Path | None = args.record_cassettes
        transport = (
            ReplayTransport(
                mode=CassetteMode.RECORD_ONCE,
                store=CassetteStore(record_dir.expanduser()),
                inner=live_transport,
            )
            if record_dir is not None
            else live_transport
        )
        pacing_profile = PacingProfile(str(args.pacing))
        pacer = PacingController(
            pacing_profile,
            transport_kind=transport.kind,
            telemetry=resolved_telemetry,
        )
        circuit_path: Path = args.circuit_file.expanduser()
        resolved_breaker = (
            breaker
            if breaker is not None
            else CircuitBreaker(state_path=circuit_path, telemetry=resolved_telemetry)
        )
        rpc = RpcClient(
            transport,
            pacing=pacer,
            circuit_breaker=resolved_breaker,
            telemetry=resolved_telemetry,
        )
        return AuthService(rpc, session_store=store)
    except BaseException:
        live_transport.close()
        raise


def _terminal_prompt_policy() -> PromptPolicy:
    if sys.stdin and sys.stdin.isatty():
        return PromptPolicy.INTERACTIVE
    return PromptPolicy.NON_INTERACTIVE


def _open_cli_client(
    args: argparse.Namespace,
    *,
    client_factory: Callable[[MutationPolicy], EmpowerClient] | None = None,
) -> EmpowerClient:
    policy = _resolve_cli_mutation_policy(args)
    if client_factory is not None:
        return client_factory(policy)

    replay_dir: Path | None = args.replay_cassettes
    if replay_dir is not None:
        return EmpowerClient(
            mutation_policy=policy,
            cassette_mode=CassetteMode.REPLAY_ONLY,
            cassette_dir=replay_dir.expanduser(),
        )

    record_dir: Path | None = args.record_cassettes
    cassette_mode = CassetteMode.RECORD_ONCE if record_dir is not None else None
    client = EmpowerClient.from_cached_session(
        session_path=args.session,
        circuit_state_path=args.circuit_file,
        mutation_policy=policy,
        pacing_profile=PacingProfile(str(args.pacing)),
        cassette_mode=cassette_mode,
        cassette_dir=record_dir,
    )
    # Recording must not capture a sign-in the user did not ask to record.
    if record_dir is None:
        client.auth.enable_session_refresh(
            resolve_credentials(dotenv_path=Path(".env")),
            prompt_policy=_terminal_prompt_policy(),
        )
    return client


@contextlib.contextmanager
def _cli_client_session(
    args: argparse.Namespace,
    *,
    client_factory: Callable[[MutationPolicy], EmpowerClient] | None = None,
) -> Generator[EmpowerClient]:
    client = _open_cli_client(args, client_factory=client_factory)
    with client:
        try:
            yield client
        finally:
            if client_factory is None:
                try:
                    client.auth.persist_if_rotated()
                except OSError as exc:
                    sys.stderr.write(
                        f"Warning: failed persisting rotated session: {redact_text(str(exc))}\n"
                    )


def _handle_auth(
    args: argparse.Namespace,
    *,
    client_factory: Callable[[MutationPolicy], EmpowerClient] | None = None,
) -> int:
    dotenv_arg: Path | None = getattr(args, "dotenv", None)
    session_path: Path = (
        args.session.expanduser()
        if args.session is not None
        else resolve_default_session_path(dotenv_path=dotenv_arg)
    )
    circuit_path: Path = args.circuit_file.expanduser()
    store = SessionStore(session_path)
    raw_inc = _resolve_raw_inclusion(args)

    subcmd = args.auth_command
    is_replay = args.replay_cassettes is not None
    if subcmd == "status":
        cached = None if is_replay else store.load()
        telemetry = build_telemetry()
        breaker = CircuitBreaker(state_path=circuit_path, telemetry=telemetry)
        circuit_snap = breaker.snapshot()
        reported_session_path = "<memory:replay>" if is_replay else str(store.path)
        result: dict[str, Any] = {
            "session_path": reported_session_path,
            "has_cached_session": cached is not None,
            "cookie_count": len(cached.cookies) if cached is not None else 0,
            "last_server_change_id": cached.last_server_change_id if cached is not None else -1,
            "saved_at_epoch": cached.saved_at_epoch if cached is not None else 0.0,
            "circuit_state": circuit_snap.state.value,
            "circuit_reason": circuit_snap.reason.value,
            "circuit_cooldown_until_epoch": circuit_snap.cooldown_until_epoch,
        }
        if args.verify and (cached is not None or is_replay):
            svc = _build_auth_service(
                args,
                store,
                breaker=breaker,
                telemetry=telemetry,
            )
            try:
                if cached is not None:
                    svc.apply_session_state(cached)
                health = svc.query_session()
                result["verified_phase"] = health.phase.value
                result["verified_auth_level"] = health.auth_level
                result["last_server_change_id"] = health.server_change_id
            finally:
                svc.close()
        _emit_json(result)
        return 0

    if subcmd == "import-curl":
        source_file: Path | None = args.file.expanduser() if args.file is not None else None
        raw_text = (
            source_file.read_text(encoding="utf-8-sig")
            if source_file is not None
            else sys.stdin.read()
        )
        imported = import_session_from_curl(raw_text)
        saved = store.save(imported)
        if source_file is not None and args.delete_source:
            source_file.unlink(missing_ok=True)
        _emit_json(
            {
                "status": "imported",
                "source": "curl",
                "session_path": str(store.path),
                "cookie_count": len(saved.cookies),
            }
        )
        return 0

    if subcmd == "import-har":
        imported = import_session_from_har(args.har_path.expanduser())
        saved = store.save(imported)
        _emit_json(
            {
                "status": "imported",
                "source": "har",
                "session_path": str(store.path),
                "cookie_count": len(saved.cookies),
            }
        )
        return 0

    if subcmd == "import-playwright":
        imported = import_session_from_playwright_storage(
            args.storage_path.expanduser(),
            csrf=str(args.csrf),
        )
        saved = store.save(imported)
        _emit_json(
            {
                "status": "imported",
                "source": "playwright_storage",
                "session_path": str(store.path),
                "cookie_count": len(saved.cookies),
            }
        )
        return 0

    if subcmd == "browser":
        if args.replay_cassettes is not None or args.record_cassettes is not None:
            raise EmpowerConfigurationError(
                "Interactive `auth browser` cannot be combined with "
                "--replay-cassettes or --record-cassettes."
            )
        if args.cdp_url is not None and (args.profile_dir is not None or args.channel is not None):
            raise EmpowerConfigurationError(
                "`--cdp-url` cannot be combined with `--profile-dir` or `--channel`."
            )
        profile_dir = args.profile_dir.expanduser() if args.profile_dir is not None else None
        channel = BrowserChannel(str(args.channel)) if args.channel is not None else None
        breaker = CircuitBreaker(state_path=circuit_path, telemetry=build_telemetry())
        # Signing in by hand is how a challenge gets solved, but it does not lift a rate limit.
        if breaker.snapshot().reason == CircuitTripReason.HTTP_RATE_LIMITED:
            breaker.before_request("/login/querySession")
        captured = bootstrap_session_via_headed_playwright(
            profile_dir=profile_dir,
            timeout_seconds=float(args.timeout),
            channel=channel,
            cdp_url=args.cdp_url,
            circuit_breaker=breaker,
        )
        saved = store.save(captured)
        # Empower just accepted a request from this browser, so an earlier challenge is over.
        breaker.reset()
        _emit_json(
            {
                "status": "bootstrapped",
                "source": "headed_playwright",
                "session_path": str(store.path),
                "cookie_count": len(saved.cookies),
                "circuit_state": breaker.snapshot().state.value,
            }
        )
        return 0

    if subcmd == "login":
        creds = resolve_credentials(dotenv_path=args.dotenv.expanduser())
        if creds is None:
            sys.stderr.write(
                "Missing EMPOWER_USERNAME/EMPOWER_EMAIL or EMPOWER_PASSWORD in env or .env.\n"
            )
            return 2
        svc = _build_auth_service(args, store)
        try:
            saved = svc.authenticate(
                creds,
                flow=AuthFlowKind(str(args.flow)),
                prompt_policy=_terminal_prompt_policy(),
            )
        finally:
            svc.close()
        reported_path = "<memory:replay>" if is_replay else str(store.path)
        _emit_json(
            {
                "status": "authenticated",
                "phase": svc.phase.value,
                "session_path": reported_path,
                "cookie_count": len(saved.cookies),
            }
        )
        return 0

    if subcmd == "keepalive":
        with _cli_client_session(args, client_factory=client_factory) as client:
            env = client.auth.keepalive()
            _emit_json(env, raw_inclusion=raw_inc)
            return 0

    if subcmd == "reset-circuit":
        breaker = CircuitBreaker(state_path=circuit_path, telemetry=build_telemetry())
        breaker.reset()
        _emit_json({"status": "reset", "circuit_state": breaker.snapshot().state.value})
        return 0

    if subcmd == "logout":
        store.clear()
        _emit_json({"status": "cleared", "session_path": str(store.path)})
        return 0

    help_parser: argparse.ArgumentParser | None = getattr(args, "_help_parser", None)
    if help_parser is not None:
        help_parser.print_help(sys.stderr)
    return 1


def _dispatch_domain_command(
    args: argparse.Namespace,
    *,
    client_factory: Callable[[MutationPolicy], EmpowerClient] | None = None,
) -> int:
    cmd = str(args.command)
    raw_inc = _resolve_raw_inclusion(args)

    if cmd == "raw":
        payload = _parse_raw_payload(args)
        with _cli_client_session(args, client_factory=client_factory) as client:
            env = client.raw_call(str(args.endpoint), payload)
            _emit_json(env, raw_inclusion=raw_inc)
            return 0

    subcmd: str | None = getattr(args, "subcommand", None)
    if not subcmd:
        help_parser: argparse.ArgumentParser | None = getattr(args, "_help_parser", None)
        if help_parser is not None:
            help_parser.print_help(sys.stderr)
        return 1

    with _cli_client_session(args, client_factory=client_factory) as client:
        result = _execute_client_subcommand(client, cmd, subcmd, args)
        _emit_json(result, raw_inclusion=raw_inc)
        return 0


def _execute_client_subcommand(
    client: EmpowerClient,
    cmd: str,
    subcmd: str,
    args: argparse.Namespace,
) -> Any:
    if cmd == "accounts":
        return _run_accounts_cmd(client, subcmd, args)
    if cmd == "holdings":
        return _run_holdings_cmd(client, subcmd, args)
    if cmd == "histories":
        return _run_histories_cmd(client, subcmd, args)
    if cmd == "transactions":
        return _run_transactions_cmd(client, subcmd, args)
    if cmd == "categories":
        return _run_categories_cmd(client, subcmd, args)
    if cmd == "tags":
        return _run_tags_cmd(client, subcmd, args)
    if cmd == "cashflow":
        return _run_cashflow_cmd(client, subcmd, args)
    if cmd == "planners":
        return _run_planners_cmd(client, subcmd, args)
    return _run_profile_cmd(client, subcmd, args)


def _run_accounts_cmd(client: EmpowerClient, subcmd: str, args: argparse.Namespace) -> Any:
    if subcmd == "list":
        return client.accounts.list_accounts()
    if subcmd == "types":
        return client.accounts.list_account_types()
    if subcmd == "bills":
        return client.accounts.list_bill_reminders()
    if subcmd == "refresh":
        return client.accounts.refresh_accounts(
            account_ids=args.account_id,
            detail_mode=RefreshDetailMode(str(args.mode)),
        )
    if subcmd == "create-manual":
        return client.accounts.create_manual_account(
            name=str(args.name),
            account_type=str(args.account_type),
            balance=parse_finite_decimal_string(str(args.balance), field_name="balance"),
            nature=BalanceNature(str(args.nature)),
            firm_name=str(args.firm),
        )
    if subcmd == "update-manual":
        bal = (
            parse_finite_decimal_string(str(args.balance), field_name="balance")
            if args.balance is not None
            else None
        )
        return client.accounts.update_manual_account(
            int(args.user_account_id),
            balance=bal,
            name=args.name,
        )
    if subcmd == "close":
        return client.accounts.close_account(int(args.user_account_id))
    if subcmd == "reopen":
        return client.accounts.reopen_account(int(args.user_account_id))
    return client.accounts.remove_manual_accounts(list(args.account_ids))


def _run_holdings_cmd(client: EmpowerClient, subcmd: str, args: argparse.Namespace) -> Any:
    if subcmd == "list":
        return client.investments.list_holdings(
            account_ids=args.account_id,
            consolidation=ConsolidationMode(str(args.consolidation)),
        )
    if subcmd == "classified":
        return client.investments.list_classified_holdings(account_ids=args.account_id)
    if subcmd == "search":
        return client.investments.search_securities(str(args.query))
    if subcmd == "add-manual":
        basis = (
            parse_finite_decimal_string(str(args.cost_basis), field_name="cost_basis")
            if args.cost_basis is not None
            else None
        )
        return client.investments.add_manual_holding(
            user_account_id=int(args.account_id),
            ticker=str(args.ticker),
            description=str(args.description),
            quantity=parse_finite_decimal_string(str(args.quantity), field_name="quantity"),
            price=parse_finite_decimal_string(str(args.price), field_name="price"),
            cost_basis=basis,
        )
    if subcmd == "update-manual":
        basis = (
            parse_finite_decimal_string(str(args.cost_basis), field_name="cost_basis")
            if args.cost_basis is not None
            else None
        )
        return client.investments.update_manual_holding(
            user_account_id=int(args.account_id),
            ticker=str(args.ticker),
            quantity=parse_finite_decimal_string(str(args.quantity), field_name="quantity"),
            price=parse_finite_decimal_string(str(args.price), field_name="price"),
            cost_basis=basis,
            holding_id=str(args.holding_id),
            description=str(args.description),
        )
    if subcmd == "set-cash":
        return client.investments.update_manual_cash_balance(
            user_account_id=int(args.account_id),
            cash_amount=parse_finite_decimal_string(str(args.amount), field_name="amount"),
        )
    return client.investments.remove_manual_holding(
        user_account_id=int(args.account_id),
        holding_id=str(args.holding_id),
        ticker=str(args.ticker),
    )


def _run_histories_cmd(client: EmpowerClient, subcmd: str, args: argparse.Namespace) -> Any:
    s_dt = parse_iso_date_string(str(args.start), field_name="start")
    e_dt = parse_iso_date_string(str(args.end), field_name="end")
    if subcmd == "net-worth":
        return client.histories.get_net_worth(s_dt, e_dt)
    if subcmd == "balances":
        return client.histories.get_account_balances(s_dt, e_dt, account_ids=args.account_id)
    if subcmd == "performance":
        if not args.account_id:
            raise EmpowerConfigurationError(
                "histories performance requires at least one --account-id."
            )
        return client.investments.get_performance(s_dt, e_dt, account_ids=args.account_id)
    return client.investments.get_quotes(s_dt, e_dt, account_ids=args.account_id)


def _run_transactions_cmd(client: EmpowerClient, subcmd: str, args: argparse.Namespace) -> Any:
    if subcmd == "list":
        return client.transactions.list_transactions(
            parse_iso_date_string(str(args.start), field_name="start"),
            parse_iso_date_string(str(args.end), field_name="end"),
            account_ids=args.account_id,
            sort_order=SortOrder(str(args.sort)),
        )
    if subcmd == "create":
        return client.transactions.create_manual_transaction(
            user_account_id=int(args.account_id),
            transaction_date=parse_iso_date_string(str(args.date), field_name="date"),
            amount=parse_finite_decimal_string(str(args.amount), field_name="amount"),
            description=str(args.description),
            category_id=args.category_id,
            merchant=str(args.merchant),
            direction=CashflowDirection(str(args.direction)),
        )
    if subcmd == "update":
        return client.transactions.update_transaction(
            int(args.user_transaction_id),
            category_id=args.category_id,
            description=args.description,
            merchant=args.merchant,
            tags=args.tag,
        )
    if subcmd == "bulk-update":
        return client.transactions.bulk_update_transactions(
            list(args.user_transaction_ids),
            category_id=args.category_id,
            description=args.description,
            merchant=args.merchant,
            tags=args.tag,
        )
    if subcmd == "split":
        specs = _parse_cli_split_specs(args)
        return client.transactions.update_transaction_splits(
            int(args.user_transaction_id),
            specs,
        )
    if subcmd == "unsplit":
        return client.transactions.unsplit_transaction(int(args.user_transaction_id))
    if subcmd == "delete-manual":
        return client.transactions.delete_manual_transaction(int(args.user_transaction_id))
    if subcmd == "recurring":
        return client.transactions.list_recurring_transactions()
    if subcmd == "delete-recurring":
        return client.transactions.delete_recurring_transaction(str(args.recurring_transaction_id))
    return client.transactions.cancel_transaction(int(args.user_transaction_id))


def _run_categories_cmd(client: EmpowerClient, subcmd: str, args: argparse.Namespace) -> Any:
    if subcmd == "list":
        return client.categories.list_categories()
    if subcmd == "create":
        return client.categories.create_category(
            str(args.name),
            kind=CategoryKind(str(args.kind)),
        )
    if subcmd == "update":
        kind = CategoryKind(str(args.kind)) if args.kind is not None else None
        return client.categories.update_category(
            int(args.category_id),
            name=str(args.name),
            kind=kind,
        )
    return client.categories.delete_category(int(args.category_id))


def _run_tags_cmd(client: EmpowerClient, subcmd: str, args: argparse.Namespace) -> Any:
    if subcmd == "list":
        return client.tags.list_tags()
    if subcmd == "create":
        return client.tags.create_tag(str(args.name))
    if subcmd == "update":
        return client.tags.update_tag(int(args.tag_id), name=str(args.name))
    return client.tags.delete_tag(int(args.tag_id))


def _run_cashflow_cmd(client: EmpowerClient, subcmd: str, args: argparse.Namespace) -> Any:
    if subcmd == "spending":
        return client.cashflow.get_user_spending(
            parse_iso_date_string(str(args.start), field_name="start"),
            parse_iso_date_string(str(args.end), field_name="end"),
        )
    if subcmd == "set-spending-target":
        return client.cashflow.set_target_spending(
            parse_finite_decimal_string(str(args.amount), field_name="amount"),
            interval=SpendingInterval(str(args.interval)),
        )
    if subcmd == "savings-target":
        return client.cashflow.get_savings_target()
    if subcmd == "set-savings-target":
        return client.cashflow.set_target_saving(
            parse_finite_decimal_string(str(args.amount), field_name="amount")
        )
    if subcmd == "annual":
        return client.cashflow.get_annual_cashflow(year=args.year)
    if subcmd == "user-budget":
        return client.cashflow.get_user_budget()
    if subcmd == "set-user-budget":
        amt = parse_finite_decimal_string(str(args.amount), field_name="amount")
        if args.create:
            return client.cashflow.add_user_budget(amt, account_ids=args.account_id)
        return client.cashflow.update_user_budget(
            amt,
            user_budget_guid=str(args.budget_guid),
            account_ids=args.account_id,
        )
    if subcmd == "category-budgets":
        return client.cashflow.list_category_budgets()
    if subcmd == "add-category-budget":
        return client.cashflow.add_category_budget(
            category_id=int(args.category_id),
            amount=parse_finite_decimal_string(str(args.amount), field_name="amount"),
        )
    if subcmd == "update-category-budget":
        return client.cashflow.update_category_budget(
            str(args.budget_id),
            amount=parse_finite_decimal_string(str(args.amount), field_name="amount"),
            category_id=args.category_id,
        )
    if subcmd == "delete-category-budget":
        return client.cashflow.delete_category_budget(str(args.budget_id))
    return client.cashflow.list_transfers()


def _run_planners_cmd(client: EmpowerClient, subcmd: str, args: argparse.Namespace) -> Any:
    if subcmd == "overview":
        return client.planners.get_retirement_overview()
    if subcmd == "plans":
        return client.planners.list_retirement_plans()
    if subcmd == "goals":
        return client.planners.list_retirement_goals()
    if subcmd == "financial":
        return client.planners.get_financial_planner()
    if subcmd == "clone-plan":
        return client.planners.clone_retirement_plan(str(args.plan_id), name=str(args.name))
    if subcmd == "emergency-fund":
        return client.planners.get_emergency_fund()
    if subcmd == "save-emergency-fund":
        return client.planners.save_emergency_fund(
            goal_amount=parse_finite_decimal_string(
                str(args.goal_amount),
                field_name="goal_amount",
            ),
            user_guid=str(args.user_guid),
            goal_guid=str(args.goal_guid),
            linked_account_ids=args.account_id,
            cash_user_account_id=args.cash_account_id,
        )
    if subcmd == "debt-info":
        s_dt = (
            parse_iso_date_string(str(args.start), field_name="start")
            if args.start is not None
            else None
        )
        e_dt = (
            parse_iso_date_string(str(args.end), field_name="end") if args.end is not None else None
        )
        return client.planners.get_user_debt_info(start_date=s_dt, end_date=e_dt)
    return client.planners.delete_retirement_plan(str(args.plan_id))


def _run_profile_cmd(client: EmpowerClient, subcmd: str, args: argparse.Namespace) -> Any:
    if subcmd == "me":
        return client.profile.get_user_profile()
    if subcmd == "devices":
        return client.profile.list_bound_devices()
    if subcmd == "persons":
        return client.profile.list_persons()
    if subcmd == "messages":
        return client.profile.list_messages()
    if subcmd == "insights":
        return client.profile.list_insights()
    if subcmd == "documents":
        return client.profile.list_edocuments()
    return client.profile.update_messages(
        list(args.message_ids),
        read_status=MessageReadStatus(str(args.status)),
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    client_factory: Callable[[MutationPolicy], EmpowerClient] | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return 1

    subcmd: str = getattr(args, "auth_command", None) or getattr(args, "subcommand", None) or ""
    name = f"pc {args.command} {subcmd}".rstrip()
    with build_telemetry().tracer.start_as_current_span(
        name,
        attributes={"pc.command": name},
        record_exception=False,
        set_status_on_exception=False,
    ) as span:
        try:
            exit_code = _run_command(args, client_factory=client_factory)
        except (EmpowerError, OSError, UnicodeDecodeError) as exc:
            record_span_error(span, exc)
            message = redact_text(str(exc))
            logger.error("%s failed: [%s] %s", name, type(exc).__name__, message)
            sys.stderr.write(f"Error: [{type(exc).__name__}] {message}\n")
            exit_code = 1
        except BaseException as exc:
            record_span_error(span, exc)
            logger.error("%s crashed: [%s]", name, type(exc).__name__)
            raise
        span.set_attribute("process.exit.code", exit_code)
        logger.info("%s exited with code %d", name, exit_code)
        return exit_code


def _run_command(
    args: argparse.Namespace,
    *,
    client_factory: Callable[[MutationPolicy], EmpowerClient] | None,
) -> int:
    if args.command == "routes":
        items = serialize_routes(args.domain)
        _emit_json({"count": len(items), "routes": items})
        return 0

    if args.command == "discover-routes":
        report = scan_bundle_paths(list(args.paths))
        _emit_json(report.to_dict())
        return 0

    if args.command == "auth":
        return _handle_auth(args, client_factory=client_factory)

    return _dispatch_domain_command(args, client_factory=client_factory)


def run() -> int:
    """Process entrypoint: OTLP export around `main`."""
    # stderr stays reserved for the command's own messages; telemetry must not add to it.
    logging.basicConfig(handlers=[logging.NullHandler()])
    configure_otlp_export("pc", probe=CollectorProbe.REQUIRE_LISTENING)
    return main()


if __name__ == "__main__":
    raise SystemExit(run())
