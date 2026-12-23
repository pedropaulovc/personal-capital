"""Unit tests for static SPA route discovery, CLI (`pc`), serialization, and MCP server."""

from __future__ import annotations

import json
import os
from decimal import Decimal
from pathlib import Path
from typing import TYPE_CHECKING, Any

import anyio
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from personal_capital import (
    CassetteStore,
    EmpowerClient,
    EmpowerConfigurationError,
    EndpointSafety,
    ExecutionStatus,
    MutationPolicy,
    RawFieldInclusion,
    ReplayTransport,
    RouteCatalogMatch,
    create_mcp_server,
    extract_routes_from_js_text,
    infer_route_safety,
    scan_bundle_paths,
    serialize_model,
)
from personal_capital.cli import main as cli_main
from personal_capital.transport.protocol import HttpRequest, HttpResponse

if TYPE_CHECKING:
    from _pytest.capture import CaptureFixture


def _stub_client_factory(policy: MutationPolicy) -> EmpowerClient:
    def responder(req: HttpRequest) -> HttpResponse:
        path = req.url.split("/api", 1)[-1]
        payload_map: dict[str, Any] = {"ok": True, "endpoint": path}
        if path == "/newaccount/getAccounts2":
            payload_map = {
                "networth": "100000.00",
                "assets": "105000.00",
                "liabilities": "5000.00",
                "accounts": [
                    {
                        "userAccountId": 1001,
                        "name": "Checking",
                        "firmName": "Bank",
                        "accountType": "Checking",
                        "accountTypeGroup": "BANK",
                        "balance": "105000.00",
                        "isAsset": True,
                    }
                ],
            }
        elif path == "/account/getHistories":
            payload_map = {
                "networthSummary": {"dateRangeChange": "1000.00"},
                "networthHistories": [{"date": "2026-12-19", "networth": "100000.00"}],
                "histories": [
                    {
                        "date": "2026-12-19",
                        "balances": {"1001": "105000.00", "aggregateBalance": "105000.00"},
                    }
                ],
            }
        elif path in ("/invest/getHoldings", "/invest/getClassifiedHoldings"):
            payload_map = {
                "holdingsTotalValue": "50000.00",
                "holdings": [
                    {
                        "userAccountId": 1001,
                        "ticker": "VTI",
                        "description": "Vanguard Total Stock Market",
                        "quantity": "100",
                        "price": "500.00",
                        "value": "50000.00",
                    }
                ],
            }
        elif path == "/invest/searchSecurity":
            payload_map = {"securities": [{"ticker": "VTI", "description": "Vanguard ETF"}]}
        elif path == "/account/getPerformanceHistories":
            payload_map = {
                "performanceHistory": [{"date": "2026-12-19", "aggregatePerformance": "4.5"}],
                "benchmarkPerformanceHistory": [{"date": "2026-12-19", "^INX": "4.1"}],
                "accountSummaries": [{"userAccountId": 1001, "currentBalance": "50000.00"}],
            }
        elif path == "/invest/getQuotes":
            payload_map = {
                "histories": {"YOU": [{"date": "2026-12-19", "percentChange": "1.2"}]},
                "quotes": [
                    {"ticker": "^INX", "last": "6100.00", "change": "10", "percentChange": "0.16"}
                ],
            }
        elif path == "/transaction/getUserTransactions":
            payload_map = {
                "moneyIn": "1000.00",
                "moneyOut": "50.00",
                "transactions": [
                    {
                        "userTransactionId": 9001,
                        "userAccountId": 1001,
                        "transactionDate": "2026-12-19",
                        "description": "Coffee",
                        "categoryId": 14,
                        "categoryName": "Restaurants",
                        "amount": "5.00",
                        "isCashOut": True,
                    }
                ],
            }
        elif path == "/transactioncategory/getCategories":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {"success": True, "authLevel": "SESSION_AUTHENTICATED"},
                        "spData": [
                            {"transactionCategoryId": 14, "name": "Restaurants", "type": "EXPENSE"}
                        ],
                    }
                ),
                url=req.url,
            )
        elif path == "/transactiontag/getTags":
            payload_map = {"tags": [{"tagId": 71, "name": "tax"}]}
        elif path == "/account/getUserSpending":
            payload_map = {
                "intervals": [{"type": "MONTH", "current": "500.00", "target": "2000.00"}]
            }
        elif path == "/account/getTargetSaving":
            payload_map = {"targetSaving": "24000.00", "currentSaving": "20000.00"}
        elif path in ("/transfer/getTransfers", "/transfer/getRecentTransfers"):
            payload_map = {
                "transfers": [{"transferId": 501, "amount": "250.00", "status": "COMPLETED"}]
            }
        elif path == "/invest/getMyLifePlans":
            payload_map = {
                "plans": [{"planId": "P-1", "name": "Base Plan", "probabilityOfSuccess": "90"}]
            }
        elif path == "/invest/getMyLifeGoals":
            payload_map = {"goals": [{"goalId": "G-1", "name": "Travel", "amount": "12000.00"}]}
        elif path == "/financialplanner/getFinancialPlanner":
            payload_map = {"emergencySavingsBalance": "30000.00", "totalDebt": "0.00"}
        elif path == "/profile/getUserProfile":
            payload_map = {"userGuid": "u-1", "email": "user@example.test", "firstName": "Alex"}
        elif path == "/profile/getBoundDevices":
            payload_map = {"devices": [{"deviceId": "d-1", "deviceName": "Chrome"}]}
        elif path == "/person/getPersons":
            payload_map = {
                "persons": [{"personId": "p-1", "firstName": "Alex", "relationship": "SELF"}]
            }
        elif path in ("/message/getUserMessages", "/message/getInsights"):
            payload_map = {
                "messages": [{"userMessageId": "m-1", "title": "Update", "hasViewed": False}]
            }
        elif path == "/filecabinet/getEdocuments":
            payload_map = {"documents": [{"documentId": "doc-1", "name": "Statement.pdf"}]}

        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {
                        "success": True,
                        "authLevel": "SESSION_AUTHENTICATED",
                        "csrf": "live-secret-csrf-999",
                        "username": "secret.user@example.test",
                    },
                    "spData": payload_map,
                }
            ),
            url=req.url,
        )

    return EmpowerClient(ReplayTransport(stub_handler=responder), mutation_policy=policy)


def test_static_spa_route_discovery_and_serialization(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "spa_assets"
    bundle_dir.mkdir()
    js_file = bundle_dir / "app.chunk.js"
    js_file.write_text(
        """
        const A = "https://pc-api.empower-retirement.com/api/newaccount/getAccounts2";
        const B = '/api/NewAccount/GetAccounts';
        const B2 = "/NewAccount/getAccounts2";
        const B_MISMATCH = "/newaccount/shouldNotMatchMismatchedQuote';
        const C = `invest/getBrandNewAnalyticsV4`;
        const D = "/api/transfer/submitTransferV9";
        const E = "/api/unknownsvc/notEmpower";
        const F = "/api/credential/authenticatePasskey";
        const G = "/api/fptopicuser/getUserTopics";
        const H = "/api/sponsor/createMoneyTransfer";
        """,
        encoding="utf-8",
    )
    # Non-scannable binary file inside directory is ignored
    (bundle_dir / "logo.png").write_bytes(b"\x89PNG\r\n")

    extracted = extract_routes_from_js_text(js_file.read_text(encoding="utf-8"))
    assert "/newaccount/getAccounts2" in extracted
    assert "/NewAccount/GetAccounts" in extracted
    assert "/NewAccount/getAccounts2" in extracted
    assert "/newaccount/shouldNotMatchMismatchedQuote" not in extracted
    assert "/invest/getBrandNewAnalyticsV4" in extracted
    assert "/transfer/submitTransferV9" in extracted
    assert "/fptopicuser/getUserTopics" in extracted
    assert "/sponsor/createMoneyTransfer" in extracted
    assert "/unknownsvc/notEmpower" not in extracted

    assert (
        infer_route_safety("/transfer/submitTransferV9") == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT
    )
    assert infer_route_safety("/invest/getBrandNewAnalyticsV4") == EndpointSafety.READ
    assert infer_route_safety("/invest/saveCustomWidget") == EndpointSafety.DASHBOARD_MUTATION
    assert (
        infer_route_safety("/sponsor/createMoneyTransfer")
        == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT
    )
    assert infer_route_safety("/credential/authenticatePasskey") == EndpointSafety.AUTH_FLOW
    assert infer_route_safety("/credential/getTotpRecoveryCodes") == EndpointSafety.AUTH_FLOW
    assert infer_route_safety("/login/querySession") == EndpointSafety.READ

    report = scan_bundle_paths([bundle_dir, js_file])
    assert report.scanned_files == 1
    assert any(
        r.path == "/newaccount/getAccounts2" and r.status == RouteCatalogMatch.CATALOGED
        for r in report.cataloged_matches
    )
    assert any(
        r.path == "/NewAccount/GetAccounts" and r.status == RouteCatalogMatch.CASE_DRIFT
        for r in report.case_drift_routes
    )
    assert any(
        r.path == "/invest/getBrandNewAnalyticsV4" and r.status == RouteCatalogMatch.UNCATALOGED
        for r in report.uncataloged_routes
    )
    assert len(report.missing_from_bundle) > 100

    report_dict = report.to_dict()
    assert report_dict["scanned_files"] == 1

    # Validation guards on scan_bundle_paths & serialize_model
    with pytest.raises(EmpowerConfigurationError, match="At least one"):
        scan_bundle_paths([])
    with pytest.raises(EmpowerConfigurationError, match="does not exist"):
        scan_bundle_paths([tmp_path / "missing.js"])
    with pytest.raises(EmpowerConfigurationError, match="exceeds max_file_bytes"):
        scan_bundle_paths([js_file], max_file_bytes=5)

    assert serialize_model(Decimal("12.30")) == "12.30"
    assert serialize_model(Decimal("NaN")) is None
    assert serialize_model(0.0) == 0.0 and isinstance(serialize_model(0.0), float)
    assert serialize_model(float("nan")) is None
    assert serialize_model(float("inf")) is None
    assert type(serialize_model(EndpointSafety.READ)) is str
    assert serialize_model(Path("a/b")) == str(Path("a/b"))

    (bundle_dir / "second.js").write_text('const X = "/api/invest/getQuotes";', encoding="utf-8")
    with pytest.raises(EmpowerConfigurationError, match="max_files"):
        scan_bundle_paths([bundle_dir], max_files=1)
    (bundle_dir / "second.js").unlink()
    with pytest.raises(EmpowerConfigurationError, match="directory traversal limit"):
        scan_bundle_paths([bundle_dir], max_visited_entries=1)
    with pytest.raises(EmpowerConfigurationError, match="Unsupported bundle file extension"):
        scan_bundle_paths([bundle_dir / "logo.png"])
    with _stub_client_factory(MutationPolicy.READ_ONLY) as cl:
        acct = cl.accounts.list_accounts().accounts[0]
        assert "raw" not in serialize_model(acct, raw_inclusion=RawFieldInclusion.OMIT_RAW)
        assert "raw" in serialize_model(acct, raw_inclusion=RawFieldInclusion.INCLUDE_RAW)


def test_cli_full_domain_coverage_dry_run_live_write_and_vcr_replay(
    tmp_path: Path,
    capsys: CaptureFixture[str],
) -> None:
    js_bundle = tmp_path / "bundle.js"
    js_bundle.write_text('fetch("/api/newaccount/getAccounts2");', encoding="utf-8")

    # Help exit codes when command or subcommand omitted
    assert cli_main([]) == 1
    assert cli_main(["accounts"], client_factory=_stub_client_factory) == 1
    _ = capsys.readouterr()

    # Offline discover-routes command
    assert cli_main(["discover-routes", str(js_bundle)]) == 0
    disc_out = json.loads(capsys.readouterr().out)
    assert disc_out["discovered_count"] == 1

    # Read commands across all domains
    read_invocations: list[list[str]] = [
        ["accounts", "list"],
        ["accounts", "types"],
        ["accounts", "bills"],
        ["holdings", "list", "--consolidation", "consolidated"],
        ["holdings", "classified"],
        ["holdings", "search", "VTI"],
        ["histories", "net-worth", "--start", "2026-12-01", "--end", "2026-12-19"],
        ["histories", "balances", "--start", "2026-12-01", "--end", "2026-12-19"],
        [
            "histories",
            "performance",
            "--start",
            "2026-12-01",
            "--end",
            "2026-12-19",
            "--account-id",
            "1001",
        ],
        ["histories", "quotes", "--start", "2026-12-01", "--end", "2026-12-19"],
        ["transactions", "list", "--start", "2026-12-01", "--end", "2026-12-19"],
        ["categories", "list"],
        ["tags", "list"],
        ["cashflow", "spending", "--start", "2026-12-01", "--end", "2026-12-19"],
        ["cashflow", "savings-target"],
        ["cashflow", "annual", "--year", "2026"],
        ["cashflow", "transfers"],
        ["planners", "overview"],
        ["planners", "plans"],
        ["planners", "goals"],
        ["planners", "financial"],
        ["profile", "me"],
        ["profile", "devices"],
        ["profile", "persons"],
        ["profile", "messages"],
        ["profile", "insights"],
        ["profile", "documents"],
        ["auth", "keepalive"],
        ["raw", "/newaccount/getAccounts2", "--field", "extra=1"],
    ]
    for argv in read_invocations:
        rc = cli_main(argv, client_factory=_stub_client_factory)
        assert rc == 0, f"Failed CLI read invocation: {argv}"
        parsed = json.loads(capsys.readouterr().out)
        assert parsed is not None

    # Mutation without --dry-run / --live-write is blocked cleanly with exit code 1
    assert cli_main(["tags", "create", "tax-2026"], client_factory=_stub_client_factory) == 1
    err_out = capsys.readouterr().err
    assert "Error:" in err_out and "MutationBlockedError" in err_out

    # Dry-run and live-write mutations across CLI domains
    assert (
        cli_main(["--dry-run", "tags", "create", "tax-2026"], client_factory=_stub_client_factory)
        == 0
    )
    dry_tag = json.loads(capsys.readouterr().out)
    assert dry_tag["execution_status"] == ExecutionStatus.DRY_RUN_SKIPPED.value

    write_invocations: list[list[str]] = [
        ["--live-write", "accounts", "refresh", "--account-id", "1001"],
        ["--live-write", "accounts", "create-manual", "--name", "Cash Box", "--balance", "500.00"],
        ["--live-write", "accounts", "update-manual", "1001", "--balance", "600.00"],
        ["--live-write", "accounts", "close", "1001"],
        ["--live-write", "accounts", "reopen", "1001"],
        ["--live-write", "accounts", "remove-manual", "1001"],
        [
            "--live-write",
            "holdings",
            "add-manual",
            "--account-id",
            "1001",
            "--ticker",
            "VTI",
            "--description",
            "Vanguard ETF",
            "--quantity",
            "10",
            "--price",
            "300.00",
        ],
        [
            "--live-write",
            "holdings",
            "update-manual",
            "--account-id",
            "1001",
            "--ticker",
            "VTI",
            "--quantity",
            "12",
            "--price",
            "305.00",
        ],
        ["--live-write", "holdings", "set-cash", "--account-id", "1001", "--amount", "1500.00"],
        ["--live-write", "holdings", "remove-manual", "--account-id", "1001", "--ticker", "VTI"],
        [
            "--live-write",
            "transactions",
            "create",
            "--account-id",
            "1001",
            "--date",
            "2026-12-19",
            "--amount",
            "25.00",
            "--description",
            "Lunch",
        ],
        ["--live-write", "transactions", "update", "9001", "--category-id", "14", "--tag", "work"],
        ["--live-write", "transactions", "cancel", "9001"],
        ["--live-write", "categories", "create", "Custom Cat", "--kind", "expense"],
        [
            "--live-write",
            "categories",
            "update",
            "501",
            "--name",
            "Renamed Cat",
            "--kind",
            "income",
        ],
        ["--live-write", "categories", "delete", "501"],
        ["--live-write", "tags", "update", "71", "--name", "tax-updated"],
        ["--live-write", "tags", "delete", "71"],
        ["--live-write", "cashflow", "set-spending-target", "3500.00"],
        ["--live-write", "cashflow", "set-savings-target", "36000.00"],
        ["--live-write", "planners", "clone-plan", "P-1", "--name", "Copy"],
        ["--live-write", "planners", "delete-plan", "P-2"],
        ["--live-write", "profile", "mark-messages", "m-1", "--status", "viewed"],
    ]
    for argv in write_invocations:
        rc = cli_main(argv, client_factory=_stub_client_factory)
        assert rc == 0, f"Failed CLI write invocation: {argv}"
        receipt = json.loads(capsys.readouterr().out)
        assert receipt["execution_status"] == ExecutionStatus.EXECUTED.value

    # Forbidden money movement route fails with exit code 1 even under --live-write
    assert (
        cli_main(
            ["--live-write", "raw", "/transfer/submitTransfer", "--data", '{"amount":"100"}'],
            client_factory=_stub_client_factory,
        )
        == 1
    )
    forbidden_err = capsys.readouterr().err
    assert "Error:" in forbidden_err and "MutationBlockedError" in forbidden_err

    # Offline --replay-cassettes works without any session.json file on disk
    cassette_dir = tmp_path / "offline_cassettes"
    store = CassetteStore(cassette_dir)
    store.save(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/newaccount/getAccounts2",
        request_payload={"apiClient": "WEB"},
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps(
            {
                "spHeader": {"success": True},
                "spData": {"networth": "777.00", "accounts": []},
            }
        ),
    )
    assert cli_main(["--replay-cassettes", str(cassette_dir), "accounts", "list"]) == 0
    vcr_out = json.loads(capsys.readouterr().out)
    assert vcr_out["summary"]["networth"] == "777.00"

    # Offline --replay-cassettes auth status --verify works offline and preserves float types
    store.save(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/login/querySession",
        request_payload={"apiClient": "WEB"},
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps(
            {
                "spHeader": {
                    "success": True,
                    "authLevel": "SESSION_AUTHENTICATED",
                    "SP_HEADER_VERSION": 88,
                },
                "spData": {},
            }
        ),
    )
    assert (
        cli_main(
            [
                "--session",
                str(tmp_path / "absent_sess.json"),
                "--circuit-file",
                str(tmp_path / "absent_cb.json"),
                "--replay-cassettes",
                str(cassette_dir),
                "auth",
                "status",
                "--verify",
            ]
        )
        == 0
    )
    status_vcr = json.loads(capsys.readouterr().out)
    assert status_vcr["verified_auth_level"] == "SESSION_AUTHENTICATED"
    assert status_vcr["last_server_change_id"] == 88
    assert status_vcr["session_path"] == "<memory:replay>"
    assert isinstance(status_vcr["saved_at_epoch"], float)

    # CLI keepalive and --include-raw raw must redact header.csrf, header.username, and header.raw
    assert (
        cli_main(["--include-raw", "auth", "keepalive"], client_factory=_stub_client_factory) == 0
    )
    ka_out = json.loads(capsys.readouterr().out)
    assert ka_out["header"]["csrf"] == "***REDACTED***"
    assert ka_out["header"]["username"] == "***REDACTED***"
    assert ka_out["header"]["raw"]["csrf"] == "***REDACTED***"
    assert ka_out["header"]["raw"]["username"] == "***REDACTED***"

    # Strict ISO date & decimal parsing guards
    assert (
        cli_main(
            ["histories", "net-worth", "--start", "2026-W01-1", "--end", "2026-12-19"],
            client_factory=_stub_client_factory,
        )
        == 1
    )
    assert "YYYY-MM-DD" in capsys.readouterr().err
    assert (
        cli_main(
            ["--dry-run", "cashflow", "set-spending-target", "12,50"],
            client_factory=_stub_client_factory,
        )
        == 1
    )
    assert "ambiguous comma" in capsys.readouterr().err


def test_mcp_server_tools_and_mutation_policy_gating(tmp_path: Path) -> None:
    js_bundle = tmp_path / "mcp_bundle.js"
    js_bundle.write_text('fetch("/api/transactiontag/getTags");', encoding="utf-8")

    # Default max_mutation_policy is DRY_RUN: reads and dry_run writes work, live_write is blocked
    dry_server = create_mcp_server(
        client_factory=_stub_client_factory,
        session_path=tmp_path / "nonexistent_session.json",
        circuit_state_path=tmp_path / "cb.json",
    )

    async def _exercise_dry_server() -> None:
        tools = await dry_server.list_tools()
        tool_names = {t.name for t in tools}
        assert len(tool_names) >= 22
        assert "list_accounts" in tool_names
        assert "manage_tag" in tool_names
        assert "call_cataloged_rpc" in tool_names

        r_status = await dry_server.call_tool("get_session_status", {})
        assert not getattr(r_status, "is_error", False)

        r_disc = await dry_server.call_tool(
            "discover_spa_routes",
            {"bundle_paths": [str(js_bundle)]},
        )
        assert not getattr(r_disc, "is_error", False)

        read_calls: list[tuple[str, dict[str, Any]]] = [
            ("list_cataloged_routes", {"domain": "tags"}),
            ("list_accounts", {}),
            ("get_net_worth_history", {"start_date": "2026-12-01", "end_date": "2026-12-19"}),
            (
                "get_account_balances_history",
                {"start_date": "2026-12-01", "end_date": "2026-12-19", "account_ids": [1001]},
            ),
            ("list_holdings", {"consolidation": "consolidated"}),
            (
                "get_investment_performance",
                {"start_date": "2026-12-01", "end_date": "2026-12-19", "account_ids": [1001]},
            ),
            ("get_quotes", {"start_date": "2026-12-01", "end_date": "2026-12-19"}),
            ("list_transactions", {"start_date": "2026-12-01", "end_date": "2026-12-19"}),
            ("list_categories", {}),
            ("list_tags", {}),
            (
                "get_spending_and_savings_summary",
                {"start_date": "2026-12-01", "end_date": "2026-12-19"},
            ),
            ("get_planners_summary", {}),
            ("get_profile_summary", {}),
        ]
        for tool_name, tool_args in read_calls:
            res = await dry_server.call_tool(tool_name, tool_args)
            assert not getattr(res, "is_error", False), f"MCP read tool failed: {tool_name}"

        # dry_run write succeeds
        dry_write = await dry_server.call_tool(
            "manage_tag",
            {"action": "create", "name": "mcp-tag", "execution_mode": "dry_run"},
        )
        assert not getattr(dry_write, "is_error", False)

        # live_write is blocked with a clear ToolError when max_mutation_policy == DRY_RUN
        with pytest.raises(ToolError, match="MCP server caps mutations"):
            await dry_server.call_tool(
                "manage_tag",
                {"action": "create", "name": "mcp-tag", "execution_mode": "live_write"},
            )

    anyio.run(_exercise_dry_server)

    # Server configured with max_mutation_policy=LIVE_WRITE allows dashboard writes
    # while STILL structurally blocking FORBIDDEN_MONEY_MOVEMENT
    live_server = create_mcp_server(
        client_factory=_stub_client_factory,
        max_mutation_policy=MutationPolicy.LIVE_WRITE,
    )

    async def _exercise_live_server() -> None:
        for write_call in (
            ("manage_tag", {"action": "create", "name": "t1", "execution_mode": "live_write"}),
            (
                "manage_category",
                {
                    "action": "create",
                    "name": "c1",
                    "kind": "expense",
                    "execution_mode": "live_write",
                },
            ),
            (
                "update_transaction",
                {"user_transaction_id": 9001, "category_id": 14, "execution_mode": "live_write"},
            ),
            (
                "create_manual_transaction",
                {
                    "user_account_id": 1001,
                    "transaction_date": "2026-12-19",
                    "amount": "19.99",
                    "description": "Book",
                    "execution_mode": "live_write",
                },
            ),
            ("refresh_accounts", {"account_ids": [1001], "execution_mode": "live_write"}),
            (
                "manage_manual_account",
                {
                    "action": "create",
                    "name": "Vault",
                    "balance": "1000.00",
                    "execution_mode": "live_write",
                },
            ),
            (
                "manage_manual_holding",
                {
                    "action": "set_cash",
                    "user_account_id": 1001,
                    "cash_amount": "500.00",
                    "execution_mode": "live_write",
                },
            ),
            (
                "set_budget_or_savings_target",
                {"target_kind": "spending", "amount": "2500.00", "execution_mode": "live_write"},
            ),
            (
                "mark_messages_read_status",
                {"message_ids": ["m-1"], "read_status": "viewed", "execution_mode": "live_write"},
            ),
            (
                "call_cataloged_rpc",
                {
                    "endpoint": "/transactiontag/removeTag",
                    "payload": {"tagId": "71"},
                    "execution_mode": "live_write",
                },
            ),
        ):
            res = await live_server.call_tool(write_call[0], write_call[1])
            assert not getattr(res, "is_error", False), f"MCP write tool failed: {write_call[0]}"

        with pytest.raises(ToolError, match="FORBIDDEN_MONEY_MOVEMENT"):
            await live_server.call_tool(
                "call_cataloged_rpc",
                {
                    "endpoint": "/transfer/submitTransfer",
                    "payload": {"amount": "1000"},
                    "execution_mode": "live_write",
                },
            )

        # Uncataloged and AUTH_FLOW endpoints are also blocked on call_cataloged_rpc
        with pytest.raises(ToolError, match="not in ROUTE_CATALOG"):
            await live_server.call_tool(
                "call_cataloged_rpc",
                {
                    "endpoint": "/transfer/submitTransferV99",
                    "execution_mode": "live_write",
                },
            )
        with pytest.raises(ToolError, match="AUTH_FLOW"):
            await live_server.call_tool(
                "call_cataloged_rpc",
                {
                    "endpoint": "/credential/challengeSms",
                    "execution_mode": "read_only",
                },
            )
        # Cataloged credential/TOTP/Fastlink routes and reserved protocol keys are blocked too
        for blocked_ep in (
            "/credential/getTotpRecoveryCodes",
            "/site/getOnUs401KSiteCredential",
            "/fastlink/getAuthenticationDetails",
            "/newaccount/updateCredentials",
        ):
            with pytest.raises(ToolError, match="credential"):
                await live_server.call_tool(
                    "call_cataloged_rpc",
                    {"endpoint": blocked_ep, "execution_mode": "live_write"},
                )
        with pytest.raises(ToolError, match="reserved"):
            await live_server.call_tool(
                "call_cataloged_rpc",
                {
                    "endpoint": "/transactiontag/getTags",
                    "payload": {"csrf": "injected"},
                    "execution_mode": "read_only",
                },
            )

        # Invalid category kind error lists only custom kinds (no 'uncategorized')
        with pytest.raises(ToolError) as kind_exc:
            await live_server.call_tool(
                "manage_category",
                {"action": "create", "name": "Test", "kind": "uncategorized"},
            )
        assert "uncategorized" not in str(kind_exc.value).split("expected one of:", 1)[-1]

        # Unused cost_basis="" on set_cash/remove is ignored cleanly
        res_cash_unused_basis = await live_server.call_tool(
            "manage_manual_holding",
            {
                "action": "set_cash",
                "user_account_id": 1001,
                "cash_amount": "250.00",
                "cost_basis": "",
                "execution_mode": "dry_run",
            },
        )
        assert not getattr(res_cash_unused_basis, "is_error", False)

        # Invalid enum string converts cleanly into redacted ToolError (no raw ValueError crash)
        with pytest.raises(ToolError, match="Invalid consolidation"):
            await live_server.call_tool("list_holdings", {"consolidation": "bogus"})

        # Omitting balance on manual account rename and omitting kind on category rename
        # must NOT inject balance="0" or type="EXPENSE"
        acct_rename_dry = await live_server.call_tool(
            "manage_manual_account",
            {
                "action": "update",
                "user_account_id": 1001,
                "name": "Emergency Fund",
                "execution_mode": "dry_run",
            },
        )
        acct_txt = str(acct_rename_dry)
        assert "Emergency Fund" in acct_txt
        assert '"balance"' not in acct_txt

        cat_rename_dry = await live_server.call_tool(
            "manage_category",
            {
                "action": "update",
                "category_id": 501,
                "name": "Bonus",
                "execution_mode": "dry_run",
            },
        )
        cat_txt = str(cat_rename_dry)
        assert "Bonus" in cat_txt
        assert "EXPENSE" not in cat_txt

        # Omitting cash_amount on set_cash or omitting quantity on holding update raises ToolError
        with pytest.raises(ToolError, match="cash_amount is required"):
            await live_server.call_tool(
                "manage_manual_holding",
                {"action": "set_cash", "user_account_id": 1001, "price": "500.00"},
            )
        with pytest.raises(ToolError, match="quantity is required"):
            await live_server.call_tool(
                "manage_manual_holding",
                {"action": "update", "user_account_id": 1001, "ticker": "VTI", "price": "300.00"},
            )

        # call_cataloged_rpc redacts header.csrf
        raw_res = await live_server.call_tool(
            "call_cataloged_rpc",
            {"endpoint": "/transactiontag/getTags", "execution_mode": "read_only"},
        )
        assert "live-secret-csrf-999" not in str(raw_res)

    anyio.run(_exercise_live_server)

    # Corrupt/untrusted session file reports session_status="invalid" (not "missing")
    from personal_capital.mcp_server import build_mcp_arg_parser, resolve_mcp_cli_policy
    from personal_capital.session import (
        CookieRecord,
        SessionState,
        SessionStore,
        write_private_atomic,
    )

    bad_sess = tmp_path / "bad_session.json"
    write_private_atomic(
        bad_sess,
        json.dumps(
            {"version": 1, "csrf": "tok", "base_url": "https://evil.example", "cookies": []}
        ),
    )
    bad_server = create_mcp_server(session_path=bad_sess, circuit_state_path=tmp_path / "cb2.json")

    async def _check_invalid_status() -> None:
        res = await bad_server.call_tool("get_session_status", {})
        assert "invalid" in str(res)

    anyio.run(_check_invalid_status)

    # Corrupt non-JSON existing session file also reports session_status="invalid" (not "missing")
    corrupt_sess = tmp_path / "corrupt_raw_session.json"
    write_private_atomic(corrupt_sess, "{corrupt-json")
    corrupt_srv = create_mcp_server(
        session_path=corrupt_sess,
        circuit_state_path=tmp_path / "cb_corrupt.json",
    )

    async def _check_corrupt_status() -> None:
        res = await corrupt_srv.call_tool("get_session_status", {})
        assert "invalid" in str(res)

    anyio.run(_check_corrupt_status)

    # Clients use these hints to skip approval, so a write tool must never look read-only
    async def _check_tool_annotations() -> None:
        hints = {t.name: t.annotations for t in await corrupt_srv.list_tools()}
        assert all(h is not None for h in hints.values())
        writable = {n for n, h in hints.items() if h is not None and not h.read_only_hint}
        assert writable == {n for n, h in hints.items() if h is not None and h.destructive_hint}
        assert writable == {
            "bulk_update_transactions",
            "call_cataloged_rpc",
            "create_manual_transaction",
            "delete_recurring_transaction",
            "manage_category",
            "manage_category_budget",
            "manage_manual_account",
            "manage_manual_holding",
            "manage_tag",
            "manage_user_budget",
            "mark_messages_read_status",
            "refresh_accounts",
            "save_emergency_fund",
            "set_budget_or_savings_target",
            "split_transaction",
            "update_transaction",
        }

    anyio.run(_check_tool_annotations)

    # EMPOWER_MCP_MUTATION_POLICY validation (case-insensitive valid, SystemExit on invalid)
    mcp_parser = build_mcp_arg_parser()
    old_env = os.environ.get("EMPOWER_MCP_MUTATION_POLICY")
    try:
        os.environ["EMPOWER_MCP_MUTATION_POLICY"] = " LIVE_WRITE "
        assert resolve_mcp_cli_policy(mcp_parser, None) == MutationPolicy.LIVE_WRITE
        os.environ["EMPOWER_MCP_MUTATION_POLICY"] = "not_a_policy"
        with pytest.raises(SystemExit):
            resolve_mcp_cli_policy(mcp_parser, None)
    finally:
        os.environ.pop("EMPOWER_MCP_MUTATION_POLICY", None)
        if old_env is not None:
            os.environ["EMPOWER_MCP_MUTATION_POLICY"] = old_env

    # Live-path MCP _client_session persists rotated spHeader.csrf back to SessionStore
    live_sess_path = tmp_path / "live_mcp_sess.json"
    SessionStore(live_sess_path).save(
        SessionState(
            csrf="initial-csrf-1",
            cookies=(
                CookieRecord(name="JSESSIONID", value="s1", domain=".empower-retirement.com"),
            ),
        )
    )

    # Subclass EmpowerClient in mcp_server to inject stub transport with real from_cached_session
    def _rot_responder(req: HttpRequest) -> HttpResponse:
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {
                        "success": True,
                        "authLevel": "SESSION_AUTHENTICATED",
                        "csrf": "rotated-csrf-2",
                        "SP_HEADER_VERSION": 55,
                    },
                    "spData": {"tags": []},
                }
            ),
            url=req.url,
        )

    class _FakeEmpowerClient(EmpowerClient):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(ReplayTransport(stub_handler=_rot_responder), **kwargs)

    import personal_capital.mcp_server as mcp_mod

    orig_mod_cls = mcp_mod.EmpowerClient
    mcp_mod.EmpowerClient = _FakeEmpowerClient  # type: ignore[misc]
    try:
        persisting_srv = create_mcp_server(
            session_path=live_sess_path,
            circuit_state_path=tmp_path / "cb3.json",
        )

        async def _call_persisting() -> None:
            # Dry-run call does NOT rotate csrf/version -> disk saved_at_epoch stays untouched
            before_dry = SessionStore(live_sess_path).load()
            assert before_dry is not None
            await persisting_srv.call_tool(
                "manage_tag",
                {"action": "create", "name": "dry-t", "execution_mode": "dry_run"},
            )
            after_dry = SessionStore(live_sess_path).load()
            assert after_dry is not None
            assert after_dry.saved_at_epoch == before_dry.saved_at_epoch
            assert after_dry.csrf == "initial-csrf-1"

            # Live read rotates spHeader.csrf -> persisted to disk
            await persisting_srv.call_tool("list_tags", {})

        anyio.run(_call_persisting)
    finally:
        mcp_mod.EmpowerClient = orig_mod_cls  # type: ignore[misc]

    reloaded_sess = SessionStore(live_sess_path).load()
    assert reloaded_sess is not None
    assert reloaded_sess.csrf == "rotated-csrf-2"
    assert reloaded_sess.last_server_change_id == 55

    # RECORD_ONCE cassette cache hit on AuthService with disk SessionStore must NOT overwrite
    # live session.json with synthetic-redacted-token or user@example.test
    from personal_capital.auth.flows import AuthService
    from personal_capital.enums import CassetteMode
    from personal_capital.rpc import RpcClient

    rec_disk_sess = tmp_path / "rec_disk_session.json"
    disk_store = SessionStore(rec_disk_sess)
    disk_store.save(
        SessionState(
            csrf="real-live-csrf-777",
            cookies=(
                CookieRecord(name="JSESSIONID", value="live-sid", domain=".empower-retirement.com"),
            ),
            username_hint="real.owner@domain.io",
            last_server_change_id=10,
        )
    )
    rec_cassettes = CassetteStore(tmp_path / "rec_once_auth_cassettes")
    rec_cassettes.save(
        method="POST",
        url="https://pc-api.empower-retirement.com/api/login/querySession",
        request_payload={"apiClient": "WEB"},
        status_code=200,
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps(
            {
                "spHeader": {
                    "success": True,
                    "authLevel": "SESSION_AUTHENTICATED",
                    "csrf": "should-be-scrubbed",
                    "username": "someone@corp.io",
                    "SP_HEADER_VERSION": 999,
                },
                "spData": {},
            }
        ),
    )
    rec_tr = ReplayTransport(
        mode=CassetteMode.RECORD_ONCE,
        store=rec_cassettes,
        inner=ReplayTransport(
            stub_handler=lambda r: (_ for _ in ()).throw(AssertionError("unexpected live send"))
        ),
    )
    rec_svc = AuthService(RpcClient(rec_tr), session_store=disk_store)
    loaded_before = disk_store.load()
    assert loaded_before is not None
    rec_svc.apply_session_state(loaded_before)
    rec_health = rec_svc.query_session()
    assert rec_health.username == "real.owner@domain.io"
    rec_svc.persist_current_session()
    loaded_after = disk_store.load()
    assert loaded_after is not None
    assert loaded_after.csrf == "real-live-csrf-777"
    assert loaded_after.username_hint == "real.owner@domain.io"
    assert loaded_after.last_server_change_id == 10

    # Prior live CSRF rotation followed by a RECORD_CACHE_HIT still persists the live rotation!
    mixed_inner = ReplayTransport(
        stub_handler=lambda req: HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {
                        "success": True,
                        "authLevel": "SESSION_AUTHENTICATED",
                        "csrf": "freshly-rotated-live-csrf",
                        "SP_HEADER_VERSION": 12,
                    },
                    "spData": {"tags": []},
                }
            ),
            url=req.url,
        )
    )
    mixed_rec_tr = ReplayTransport(
        mode=CassetteMode.RECORD_ONCE,
        store=rec_cassettes,
        inner=mixed_inner,
    )
    mixed_rpc = RpcClient(mixed_rec_tr)
    mixed_svc = AuthService(mixed_rpc, session_store=disk_store)
    mixed_svc.apply_session_state(loaded_after)
    # 1) Cache miss -> live send rotates CSRF to freshly-rotated-live-csrf
    mixed_rpc.call("/transactiontag/getTags")
    # 2) Cache hit -> RECORD_CACHE_HIT on /login/querySession
    mixed_svc.query_session()
    mixed_after = disk_store.load()
    assert mixed_after is not None
    assert mixed_after.csrf == "freshly-rotated-live-csrf"
    assert mixed_after.last_server_change_id == 12
