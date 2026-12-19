"""CLI entrypoint for personal_capital (`pc`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from personal_capital.auth import (
    AuthService,
    bootstrap_session_via_headed_playwright,
    import_session_from_curl,
    import_session_from_har,
    import_session_from_playwright_storage,
    resolve_credentials,
)
from personal_capital.circuit_breaker import CircuitBreaker
from personal_capital.enums import AuthFlowKind, PacingProfile, PromptPolicy
from personal_capital.exceptions import EmpowerError
from personal_capital.pacing import PacingController
from personal_capital.routes import serialize_routes
from personal_capital.rpc import RpcClient
from personal_capital.session import (
    DEFAULT_BROWSER_PROFILE_DIR,
    DEFAULT_CIRCUIT_PATH,
    SessionStore,
    resolve_default_session_path,
)
from personal_capital.telemetry import TelemetryInstruments, build_telemetry
from personal_capital.transport.curl_cffi_transport import CurlCffiTransport

if TYPE_CHECKING:
    from collections.abc import Sequence


def _emit_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")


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
    sub = parser.add_subparsers(dest="command")

    routes_cmd = sub.add_parser("routes", help="List cataloged Empower RPC routes and safety tiers")
    routes_cmd.add_argument(
        "--domain",
        help="Filter routes by domain (e.g. accounts, transactions, investments, planners)",
    )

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
        default=DEFAULT_BROWSER_PROFILE_DIR,
        help="Persistent Chromium profile directory",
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

    auth_sub.add_parser("reset-circuit", help="Reset an open anti-bot circuit breaker")
    auth_sub.add_parser("logout", help="Delete local cached session file")
    return parser


def _build_live_auth_service(
    args: argparse.Namespace,
    store: SessionStore,
    *,
    breaker: CircuitBreaker | None = None,
    telemetry: TelemetryInstruments | None = None,
) -> AuthService:
    resolved_telemetry = telemetry if telemetry is not None else build_telemetry()
    transport = CurlCffiTransport()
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


def _handle_auth(args: argparse.Namespace) -> int:
    dotenv_arg: Path | None = getattr(args, "dotenv", None)
    session_path: Path = (
        args.session.expanduser()
        if args.session is not None
        else resolve_default_session_path(dotenv_path=dotenv_arg)
    )
    circuit_path: Path = args.circuit_file.expanduser()
    store = SessionStore(session_path)

    subcmd = args.auth_command
    if subcmd == "status":
        cached = store.load()
        telemetry = build_telemetry()
        breaker = CircuitBreaker(state_path=circuit_path, telemetry=telemetry)
        circuit_snap = breaker.snapshot()
        result: dict[str, Any] = {
            "session_path": str(store.path),
            "has_cached_session": cached is not None,
            "cookie_count": len(cached.cookies) if cached is not None else 0,
            "last_server_change_id": cached.last_server_change_id if cached is not None else -1,
            "saved_at_epoch": cached.saved_at_epoch if cached is not None else 0.0,
            "circuit_state": circuit_snap.state.value,
            "circuit_reason": circuit_snap.reason.value,
            "circuit_cooldown_until_epoch": circuit_snap.cooldown_until_epoch,
        }
        if args.verify and cached is not None:
            svc = _build_live_auth_service(args, store, breaker=breaker, telemetry=telemetry)
            try:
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
        captured = bootstrap_session_via_headed_playwright(
            profile_dir=args.profile_dir.expanduser(),
            timeout_seconds=float(args.timeout),
        )
        saved = store.save(captured)
        _emit_json(
            {
                "status": "bootstrapped",
                "source": "headed_playwright",
                "session_path": str(store.path),
                "cookie_count": len(saved.cookies),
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
        prompt_policy = (
            PromptPolicy.INTERACTIVE
            if sys.stdin and sys.stdin.isatty()
            else PromptPolicy.NON_INTERACTIVE
        )
        svc = _build_live_auth_service(args, store)
        try:
            saved = svc.authenticate(
                creds,
                flow=AuthFlowKind(str(args.flow)),
                prompt_policy=prompt_policy,
            )
        finally:
            svc.close()
        _emit_json(
            {
                "status": "authenticated",
                "phase": svc.phase.value,
                "session_path": str(store.path),
                "cookie_count": len(saved.cookies),
            }
        )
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "routes":
        items = serialize_routes(args.domain)
        _emit_json({"count": len(items), "routes": items})
        return 0

    if args.command == "auth":
        try:
            return _handle_auth(args)
        except (EmpowerError, OSError, UnicodeDecodeError) as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 1

    parser.print_help(sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
