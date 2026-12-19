"""Unit tests for RpcClient, ROUTE_CATALOG safety tiers, dry-run, CLI, and MCP."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from personal_capital.cli import main as cli_main
from personal_capital.enums import (
    EndpointSafety,
    ExecutionStatus,
    MutationPolicy,
    UnknownRoutePolicy,
)
from personal_capital.exceptions import (
    AccountMigratedError,
    MutationBlockedError,
    SessionExpiredError,
)
from personal_capital.mcp_server import create_mcp_server
from personal_capital.routes import ROUTE_CATALOG, normalize_rpc_path
from personal_capital.rpc import RpcClient
from personal_capital.transport.protocol import HttpRequest, HttpResponse
from personal_capital.transport.replay_transport import ReplayTransport

if TYPE_CHECKING:
    from _pytest.capture import CaptureFixture


def test_normalize_rpc_path_handles_api_prefixes() -> None:
    assert normalize_rpc_path("/api/newaccount/getAccounts2") == "/newaccount/getAccounts2"
    assert normalize_rpc_path("api/newaccount/getAccounts2") == "/newaccount/getAccounts2"
    assert normalize_rpc_path("/newaccount/getAccounts2") == "/newaccount/getAccounts2"
    assert len(ROUTE_CATALOG) >= 150


@pytest.mark.parametrize(
    "forbidden_path",
    [
        "/transfer/submitTransfer",
        "/empower/investment/fundtofundtransfer",
        "/empower/investment/rebalance",
        "/mtr/executeTransaction",
        "/pcbmicrodeposit/initiate",
        "/profile/deleteUser",
    ],
)
def test_forbidden_money_movement_routes_blocked_even_under_live_write(forbidden_path: str) -> None:
    transport = ReplayTransport(
        stub_handler=lambda _: HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text='{"spHeader": {"success": true}, "spData": {}}',
            url="https://pc-api.empower-retirement.com",
        )
    )
    rpc = RpcClient(transport, mutation_policy=MutationPolicy.LIVE_WRITE)

    with pytest.raises(MutationBlockedError) as exc_info:
        rpc.call(forbidden_path, {"amount": "1000.00"})

    assert exc_info.value.safety == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT
    assert len(transport.recorded_requests) == 0


def test_dashboard_mutation_respects_read_only_dry_run_and_live_write() -> None:
    def responder(req: HttpRequest) -> HttpResponse:
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {
                        "success": True,
                        "csrf": "rotated-csrf-2",
                        "SP_HEADER_VERSION": 42,
                    },
                    "spData": {"tagId": 77, "name": "tax-deductible"},
                }
            ),
            url=req.url,
        )

    transport = ReplayTransport(stub_handler=responder)
    rpc = RpcClient(
        transport,
        mutation_policy=MutationPolicy.READ_ONLY,
        initial_csrf="csrf-1",
    )

    with pytest.raises(MutationBlockedError):
        rpc.call("/transactiontag/addTag", {"tag": "tax-deductible"})
    assert len(transport.recorded_requests) == 0

    rpc.set_mutation_policy(MutationPolicy.DRY_RUN)
    dry_env = rpc.call("/transactiontag/addTag", {"tag": "tax-deductible"})
    assert dry_env.execution_status == ExecutionStatus.DRY_RUN_SKIPPED
    assert dry_env.redacted_request_payload["csrf"] == "***REDACTED***"
    assert dry_env.redacted_request_payload["tag"] == "tax-deductible"
    assert len(transport.recorded_requests) == 0

    rpc.set_mutation_policy(MutationPolicy.LIVE_WRITE)
    live_env = rpc.call("/transactiontag/addTag", {"tag": "tax-deductible"})
    assert live_env.execution_status == ExecutionStatus.EXECUTED
    assert live_env.data["tagId"] == 77
    assert rpc.csrf == "rotated-csrf-2"
    assert rpc.last_server_change_id == 42
    assert len(transport.recorded_requests) == 1


def test_rpc_maps_session_expired_and_migration_errors() -> None:
    responses = [
        {
            "spHeader": {
                "success": False,
                "errors": [{"code": 201, "message": "Session not authenticated."}],
            }
        },
        {
            "spHeader": {
                "success": False,
                "destinationURL": "https://ira.empower-retirement.com/participant/#/sfd-login?accu=MYERIRA",
                "errors": [{"code": 920, "message": "User has migrated to the new site."}],
            }
        },
    ]

    def responder(req: HttpRequest) -> HttpResponse:
        body = responses.pop(0)
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(body),
            url=req.url,
        )

    rpc = RpcClient(ReplayTransport(stub_handler=responder), initial_csrf="stale-csrf")
    with pytest.raises(SessionExpiredError):
        rpc.call("/newaccount/getAccounts2")
    assert rpc.csrf == ""

    with pytest.raises(AccountMigratedError) as mig_exc:
        rpc.call("/login/identifyUser", {"username": "user@example.com"})
    assert mig_exc.value.destination_url is not None
    assert "MYERIRA" in mig_exc.value.destination_url


def test_unknown_route_policy_blocking() -> None:
    rpc = RpcClient(
        ReplayTransport(),
        unknown_route_policy=UnknownRoutePolicy.BLOCK_UNCATALOGED,
    )
    with pytest.raises(MutationBlockedError):
        rpc.call("/experimental/brandNewEndpoint")


def test_cli_routes_and_mcp_routes_tool(capsys: CaptureFixture[str]) -> None:
    exit_code = cli_main(["routes", "--domain", "tags"])
    assert exit_code == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["count"] == 4

    mcp_server = create_mcp_server()
    assert mcp_server.name == "personal-capital"
