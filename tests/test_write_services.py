"""Unit tests for M4-M5 safe write & CRUD services under READ_ONLY, DRY_RUN, and LIVE_WRITE."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any

import pytest

from personal_capital import (
    BalanceNature,
    CashflowDirection,
    CashManagerInclusion,
    CassetteMode,
    CassetteStore,
    CategoryKind,
    DuplicateHandling,
    EmpowerClient,
    EmpowerConfigurationError,
    EndpointSafety,
    ExecutionStatus,
    MessageReadStatus,
    MutationBlockedError,
    MutationPolicy,
    RefreshDetailMode,
    ReplayTransport,
    SpendingInterval,
    TransactionSplitSpec,
)
from personal_capital.transport.protocol import (
    HttpRequest,
    HttpResponse,
    encode_form_urlencoded,
)

if TYPE_CHECKING:
    from pathlib import Path


def _write_stub() -> ReplayTransport:
    def responder(req: HttpRequest) -> HttpResponse:
        path = req.url.split("/api", 1)[-1]
        data: dict[str, Any] = {
            "endpoint": path,
            "receivedPayload": dict(req.payload),
        }
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {
                        "success": True,
                        "authLevel": "SESSION_AUTHENTICATED",
                        "csrf": "csrf-write-1",
                        "SP_HEADER_VERSION": 42,
                    },
                    "spData": data,
                }
            ),
            url=req.url,
        )

    return ReplayTransport(stub_handler=responder)


def test_read_only_blocks_mutations_and_dry_run_skips_network() -> None:
    transport = _write_stub()
    with EmpowerClient(transport, mutation_policy=MutationPolicy.READ_ONLY) as ro_client:
        with pytest.raises(MutationBlockedError) as exc_info:
            ro_client.tags.create_tag("sandbox-tag")
        assert exc_info.value.safety == EndpointSafety.DASHBOARD_MUTATION
        assert len(transport.recorded_requests) == 0

        # Real-money transfer remains structurally FORBIDDEN even if policy is changed
        ro_client.set_mutation_policy(MutationPolicy.DRY_RUN)
        dry_receipt = ro_client.tags.create_tag("sandbox-tag")
        assert dry_receipt.execution_status == ExecutionStatus.DRY_RUN_SKIPPED
        assert dry_receipt.endpoint == "/transactiontag/addTag"
        assert dry_receipt.redacted_request_payload["tag"] == "sandbox-tag"
        assert dry_receipt.redacted_request_payload["tagName"] == "sandbox-tag"
        assert dry_receipt.redacted_request_payload["csrf"] == "***REDACTED***"
        assert len(transport.recorded_requests) == 0

        ro_client.set_mutation_policy(MutationPolicy.LIVE_WRITE)
        with pytest.raises(MutationBlockedError) as forbidden_exc:
            ro_client.raw_call("/transfer/submitTransfer", {"amount": "10.00"})
        assert forbidden_exc.value.safety == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT


def test_taxonomy_and_transactions_crud_mutations() -> None:
    transport = _write_stub()
    with EmpowerClient(transport, mutation_policy=MutationPolicy.LIVE_WRITE) as client:
        # Tags CRUD
        t_add = client.tags.create_tag("  reimbursable  ")
        assert t_add.execution_status == ExecutionStatus.EXECUTED
        assert t_add.data["receivedPayload"]["name"] == "reimbursable"
        assert t_add.data["receivedPayload"]["tagName"] == "reimbursable"

        t_upd = client.tags.update_tag(71, name="work-reimbursable")
        assert t_upd.data["receivedPayload"]["tagId"] == "71"
        assert t_upd.data["receivedPayload"]["name"] == "work-reimbursable"
        assert t_upd.data["receivedPayload"]["tagName"] == "work-reimbursable"

        t_del = client.tags.delete_tag(71)
        assert t_del.data["receivedPayload"]["tagId"] == "71"

        # Categories CRUD
        c_add = client.categories.create_category("Side Business", kind=CategoryKind.INCOME)
        assert c_add.data["receivedPayload"]["type"] == "INCOME"
        assert c_add.data["receivedPayload"]["isCustom"] == "true"

        c_upd = client.categories.update_category(
            501,
            name="Side Business Revenue",
            kind=CategoryKind.INCOME,
        )
        assert c_upd.data["receivedPayload"]["transactionCategoryId"] == "501"
        c_del = client.categories.delete_category(501)
        assert c_del.data["receivedPayload"]["transactionCategoryId"] == "501"

        with pytest.raises(EmpowerConfigurationError, match="Custom categories require"):
            client.categories.create_category("Bad", kind=CategoryKind.UNCATEGORIZED)

        # Transactions CRUD
        tx_create = client.transactions.create_manual_transaction(
            user_account_id=1001,
            transaction_date=date(2026, 12, 19),
            amount=Decimal("42.50"),
            description="Hardware Store",
            category_id=14,
            merchant="Ace Hardware",
            direction=CashflowDirection.OUTFLOW,
            cash_manager_inclusion=CashManagerInclusion.INCLUDED,
        )
        assert tx_create.data["receivedPayload"]["amount"] == "42.50"
        assert tx_create.data["receivedPayload"]["isCashOut"] == "true"
        assert tx_create.data["receivedPayload"]["includeInCashManager"] == "true"

        tx_upd = client.transactions.update_transaction(
            9001,
            user_account_id=1001,
            transaction_date=date(2026, 12, 19),
            amount=Decimal("45.00"),
            description="Hardware & Paint",
            category_id=14,
            merchant="Ace",
            tags=[71, "home"],
            cash_manager_inclusion=CashManagerInclusion.EXCLUDED,
            duplicate_handling=DuplicateHandling.MARK_DUPLICATE,
        )
        assert tx_upd.data["receivedPayload"]["customTags"] == '[71,"home"]'
        assert tx_upd.data["receivedPayload"]["includeInCashManager"] == "false"
        assert tx_upd.data["receivedPayload"]["isDuplicate"] == "true"

        tx_bulk = client.transactions.bulk_update_transactions(
            [9001, 9002],
            category_id=15,
            tags=["batch"],
        )
        assert tx_bulk.data["receivedPayload"]["userTransactionIds"] == "[9001,9002]"

        tx_splits = client.transactions.update_transaction_splits(
            9001,
            [
                TransactionSplitSpec(
                    amount=Decimal("25.00"),
                    category_id=14,
                    description="Tools",
                ),
                TransactionSplitSpec(
                    amount=Decimal("20.00"),
                    category_id=15,
                    description="Supplies",
                ),
            ],
        )
        parsed_splits = json.loads(tx_splits.data["receivedPayload"]["splits"])
        assert len(parsed_splits) == 2
        assert parsed_splits[0]["amount"] == "25.00"

        tx_cancel = client.transactions.cancel_transaction(9001)
        assert tx_cancel.data["receivedPayload"]["userTransactionId"] == "9001"

        with pytest.raises(EmpowerConfigurationError, match="at least one field"):
            client.transactions.bulk_update_transactions([9001])
        with pytest.raises(EmpowerConfigurationError, match="at least one split"):
            client.transactions.update_transaction_splits(9001, [])
        with pytest.raises(EmpowerConfigurationError, match=r"datetime\.date"):
            client.transactions.create_manual_transaction(
                user_account_id=1001,
                transaction_date=datetime(2026, 12, 19, tzinfo=UTC),
                amount=Decimal("10.00"),
                description="Bad Date",
            )


def test_accounts_investments_cashflow_planners_and_profile_mutations() -> None:
    transport = _write_stub()
    with EmpowerClient(transport, mutation_policy=MutationPolicy.LIVE_WRITE) as client:
        # Accounts mutations
        ref_std = client.accounts.refresh_accounts(account_ids=[1001])
        assert ref_std.endpoint == "/newaccount/refreshAccounts"
        ref_ext = client.accounts.refresh_accounts(detail_mode=RefreshDetailMode.EXTENDED)
        assert ref_ext.endpoint == "/newaccount/refreshAccountsWithExtendedDetails"

        created_acct = client.accounts.create_manual_account(
            name="Emergency Cash Vault",
            account_type="MANUAL_CASH",
            balance=Decimal("10000.00"),
            nature=BalanceNature.ASSET,
        )
        acct_json = json.loads(created_acct.data["receivedPayload"]["accounts"])
        assert acct_json[0]["name"] == "Emergency Cash Vault"
        assert acct_json[0]["isAsset"] is True

        upd_acct = client.accounts.update_manual_account(
            1005,
            balance=Decimal("10500.00"),
            name="Updated Vault",
        )
        assert upd_acct.data["receivedPayload"]["balance"] == "10500.00"

        assert client.accounts.update_account_info(1005, name="Vault").endpoint == (
            "/account/updateAccountInfo"
        )
        assert (
            client.accounts.update_account_overrides(
                1005,
                {"excludeFromAdvisor": "true"},
            ).endpoint
            == "/newaccount/updateAccountOverrides"
        )
        assert client.accounts.close_account(1005).endpoint == "/newaccount/closeAccount"
        assert client.accounts.reopen_account(1005).endpoint == "/newaccount/reopenAccount"
        assert client.accounts.remove_manual_accounts([1005]).endpoint == (
            "/newaccount/removeManualAccounts"
        )
        assert (
            client.accounts.assign_accounts_to_persons(
                account_ids=[1005],
                person_ids=["PER-1"],
            ).endpoint
            == "/newaccount/assignAccountsToPersons"
        )
        assert (
            client.accounts.unassign_accounts_from_persons(
                account_ids=[1005],
                person_ids=["PER-1"],
            ).endpoint
            == "/newaccount/unassignAccountsFromPersons"
        )
        assert (
            client.accounts.update_bill_reminder(
                1002,
                due_date=date(2026, 12, 28),
                amount_due=Decimal("250.00"),
            ).endpoint
            == "/account/updateBillReminder"
        )

        # Investments & manual holdings mutations
        add_h = client.investments.add_manual_holding(
            user_account_id=1005,
            ticker="VTI",
            description="Vanguard Total Stock Market ETF",
            quantity=Decimal("10"),
            price=Decimal("300.00"),
            cost_basis=Decimal("2500.00"),
        )
        assert add_h.data["receivedPayload"]["value"] == "3000.00"

        upd_h = client.investments.update_manual_holding(
            user_account_id=1005,
            ticker="VTI",
            quantity=Decimal("12"),
            price=Decimal("305.00"),
            holding_id="H-1",
        )
        assert upd_h.data["receivedPayload"]["value"] == "3660.00"

        cash_h = client.investments.update_manual_cash_balance(
            user_account_id=1005,
            cash_amount=Decimal("1250.75"),
        )
        assert cash_h.data["receivedPayload"]["sourceAssetId"] == "USER_DESCR_Cash"
        assert cash_h.data["receivedPayload"]["value"] == "1250.75"

        assert (
            client.investments.remove_manual_holding(
                user_account_id=1005,
                holding_id="H-1",
            ).endpoint
            == "/account/removeHolding"
        )
        assert (
            client.investments.update_asset_classification(
                ticker="vti",
                classifications={"usStocks": "100"},
            ).endpoint
            == "/invest/updateAssetClassification"
        )
        assert (
            client.investments.add_equity_grant({"ticker": "ACME", "totalShares": "100"}).endpoint
            == "/esog/addGrant"
        )
        assert (
            client.investments.update_equity_grant("G-1", {"vestedShares": "50"}).endpoint
            == "/esog/updateGrant"
        )
        assert client.investments.remove_equity_grant("G-1").endpoint == "/esog/removeGrant"

        # Cashflow targets
        assert (
            client.cashflow.set_target_spending(
                Decimal("3200.00"),
                interval=SpendingInterval.MONTH,
            ).endpoint
            == "/account/setTargetSpending"
        )
        assert client.cashflow.set_target_saving(Decimal("40000.00")).endpoint == (
            "/account/setTargetSaving"
        )
        assert client.cashflow.set_retirement_cashflow({"annualSpending": "90000"}).endpoint == (
            "/account/setRetirementCashFlow"
        )
        assert client.cashflow.update_retirement_cashflow({"annualSpending": "92000"}).endpoint == (
            "/account/updateRetirementCashFlow"
        )

        # Planners
        assert client.planners.save_retirement_plan({"name": "Early 55"}).endpoint == (
            "/invest/saveMyLifePlan"
        )
        assert client.planners.clone_retirement_plan("P-1", name="Copy").endpoint == (
            "/invest/cloneMyLifePlan"
        )
        assert client.planners.change_retirement_plan_status("P-1", status="ACTIVE").endpoint == (
            "/invest/changeMyLifePlanStatus"
        )
        assert client.planners.delete_retirement_plan("P-1").endpoint == "/invest/deleteMyLifePlan"
        assert (
            client.planners.save_retirement_goals([{"name": "Travel", "amount": "15000"}]).endpoint
            == "/invest/saveMyLifeGoals"
        )
        assert client.planners.remove_retirement_goals(["GOAL-1"]).endpoint == (
            "/invest/removeMyLifeGoals"
        )
        assert client.planners.save_cashflow_planner({"horizon": "10"}).endpoint == (
            "/financialplanner/saveCashFlowPlanner"
        )
        assert client.planners.save_college_planner({"childAge": "5"}).endpoint == (
            "/financialplanner/saveCollegePlanner"
        )
        assert client.planners.save_insurance_planner({"coverage": "500000"}).endpoint == (
            "/financialplanner/saveInsurancePlanner"
        )
        assert client.planners.save_estate_planner({"hasWill": "true"}).endpoint == (
            "/financialplanner/saveEstatePlanner"
        )
        assert client.planners.save_401k_planner({"contributionPct": "15"}).endpoint == (
            "/financialplanner/save401kPlanner"
        )
        assert client.planners.save_risk_tolerance({"riskLevel": "AGGRESSIVE"}).endpoint == (
            "/strategy/saveRiskToleranceRec"
        )

        # Profile, persons, messages, documents, milestones
        assert client.profile.update_user_profile({"firstName": "Alex"}).endpoint == (
            "/profile/updateUserProfile"
        )
        assert client.profile.update_preferences({"weeklyDigest": "true"}).endpoint == (
            "/profile/updatePreferences"
        )
        assert client.profile.update_ui_preferences({"theme": "dark"}).endpoint == (
            "/profile/updateUIPreferences"
        )
        assert client.profile.unbind_device("DEV-1").endpoint == "/profile/unbindDevice"
        assert (
            client.profile.create_person(
                first_name="Sam",
                last_name="Rivera",
                relationship="SPOUSE",
                birth_date=date(1990, 4, 15),
            ).endpoint
            == "/person/createPerson"
        )
        assert client.profile.update_person("PER-2", {"firstName": "Samuel"}).endpoint == (
            "/person/updatePerson"
        )
        assert client.profile.delete_person("PER-2").endpoint == "/person/deletePerson"
        msg_upd = client.profile.update_messages(["MSG-1"], read_status=MessageReadStatus.VIEWED)
        assert msg_upd.data["receivedPayload"]["hasViewed"] == "true"
        assert client.profile.remove_document("DOC-1").endpoint == "/filecabinet/removeDocument"
        assert (
            client.profile.update_milestone_status("MS-1", status="COMPLETED").endpoint
            == "/milestone/updateUserMilestoneStatus"
        )

        # Non-finite Decimal guard & negative-zero normalization
        with pytest.raises(EmpowerConfigurationError, match="finite Decimal"):
            client.cashflow.set_target_saving(Decimal("NaN"))
        with pytest.raises(EmpowerConfigurationError, match="cash_amount"):
            client.investments.update_manual_cash_balance(
                user_account_id=1005,
                cash_amount=Decimal("Infinity"),
            )
        neg_zero = client.cashflow.set_target_saving(Decimal("-0.00"))
        assert neg_zero.data["receivedPayload"]["amount"] == "0.00"


def test_write_surface_edge_cases_list_spdata_and_cassette_replay(tmp_path: Path) -> None:
    def list_responder(req: HttpRequest) -> HttpResponse:
        # Exercise actual wire form-urlencoded serialization
        encoded_wire = encode_form_urlencoded(req.payload)
        assert "csrf=" in encoded_wire
        path = req.url.split("/api", 1)[-1]
        if path == "/transaction/getUserTransactions":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {"success": True},
                        "spData": {
                            "transactions": [
                                {
                                    "userTransactionId": 774411,
                                    "userAccountId": 551100,
                                    "transactionDate": "2026-12-19",
                                    "description": "Real Txn",
                                    "amount": "15.00",
                                }
                            ]
                        },
                    }
                ),
                url=req.url,
            )
        if path == "/person/getPersons":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {"success": True},
                        "spData": {"persons": [{"personId": "real-guid-abc", "firstName": "Pat"}]},
                    }
                ),
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {"success": True},
                    "spData": [{"updatedId": 1}, {"updatedId": 2}],
                }
            ),
            url=req.url,
        )

    cassette_dir = tmp_path / "write_cassettes"
    rec_store = CassetteStore(cassette_dir)
    live_inner = ReplayTransport(stub_handler=list_responder)
    recorder = ReplayTransport(mode=CassetteMode.RECORD_ONCE, store=rec_store, inner=live_inner)

    with EmpowerClient(recorder, mutation_policy=MutationPolicy.LIVE_WRITE) as rec_client:
        txns = rec_client.transactions.list_transactions(date(2026, 12, 1), date(2026, 12, 19))
        real_txn_id = txns.transactions[0].user_transaction_id
        real_acct_id = txns.transactions[0].user_account_id
        persons = rec_client.profile.list_persons()
        real_person_id = persons[0].person_id

        # Record mutations carrying userTransactionIds & personIds + list-shaped spData
        upd_rec = rec_client.transactions.update_transaction(real_txn_id, category_id=14)
        assert len(upd_rec.items) == 2
        assign_rec = rec_client.accounts.assign_accounts_to_persons(
            account_ids=[real_acct_id],
            person_ids=[real_person_id],
        )
        assert len(assign_rec.items) == 2

    # Ensure real IDs never leaked to saved cassette JSON files
    for saved_file in cassette_dir.glob("*.json"):
        raw_text = saved_file.read_text(encoding="utf-8")
        assert "774411" not in raw_text
        assert "real-guid-abc" not in raw_text

    # Replay 100% offline using synthetic IDs read from scrubbed cassettes
    with EmpowerClient(
        mutation_policy=MutationPolicy.LIVE_WRITE,
        cassette_mode=CassetteMode.REPLAY_ONLY,
        cassette_dir=cassette_dir,
    ) as offline_client:
        syn_txns = offline_client.transactions.list_transactions(
            date(2026, 12, 1),
            date(2026, 12, 19),
        )
        syn_txn_id = syn_txns.transactions[0].user_transaction_id
        syn_acct_id = syn_txns.transactions[0].user_account_id
        syn_person_id = offline_client.profile.list_persons()[0].person_id
        assert syn_txn_id == 900001
        assert syn_person_id == "person-001"

        replayed_upd = offline_client.transactions.update_transaction(syn_txn_id, category_id=14)
        assert len(replayed_upd.items) == 2
        replayed_assign = offline_client.accounts.assign_accounts_to_persons(
            account_ids=[syn_acct_id],
            person_ids=[syn_person_id],
        )
        assert len(replayed_assign.items) == 2

    # Bare str/bytes rejection, reserved/protocol key rejection, Decimal/generator serialization
    with EmpowerClient(_write_stub(), mutation_policy=MutationPolicy.LIVE_WRITE) as guard_client:
        with pytest.raises(EmpowerConfigurationError, match="tags"):
            guard_client.transactions.update_transaction(9001, tags="work")  # type: ignore[arg-type]
        with pytest.raises(EmpowerConfigurationError, match="person_ids"):
            guard_client.accounts.assign_accounts_to_persons(
                account_ids=[1001],
                person_ids="PER-1",  # type: ignore[arg-type]
            )
        with pytest.raises(EmpowerConfigurationError, match="goal_ids"):
            guard_client.planners.remove_retirement_goals("G-1")  # type: ignore[arg-type]
        with pytest.raises(EmpowerConfigurationError, match="message_ids"):
            guard_client.profile.update_messages("MSG-1")  # type: ignore[arg-type]
        with pytest.raises(EmpowerConfigurationError, match="account_ids"):
            guard_client.accounts.remove_manual_accounts(b"12")  # type: ignore[arg-type]

        # Reserved keys, protocol keys, and None-only mappings rejected
        with pytest.raises(EmpowerConfigurationError, match="reserved"):
            guard_client.accounts.update_manual_account(
                1001,
                balance=Decimal("10.00"),
                extra_fields={"balance": "999.00"},
            )
        with pytest.raises(EmpowerConfigurationError, match="reserved"):
            guard_client.profile.update_user_profile({"csrf": "hijack"})
        with pytest.raises(EmpowerConfigurationError, match="reserved"):
            guard_client.accounts.update_account_overrides(1001, {"userAccountId": "999"})
        with pytest.raises(EmpowerConfigurationError, match="at least one non-None"):
            guard_client.profile.update_preferences({"weeklyDigest": None})

        # Decimal & date values inside extra_fields and generator of retirement goals
        rich_acct = guard_client.accounts.create_manual_account(
            name="Card",
            account_type="CREDIT_CARD",
            balance=Decimal("100.00"),
            nature=BalanceNature.LIABILITY,
            extra_fields={"creditLimit": Decimal("25000.00"), "openedOn": date(2026, 1, 1)},
        )
        decoded_acct = json.loads(rich_acct.data["receivedPayload"]["accounts"])[0]
        assert decoded_acct["creditLimit"] == "25000.00"
        assert decoded_acct["openedOn"] == "2026-01-01"

        goal_gen = ({"name": f"Goal {i}", "amount": Decimal("5000.00")} for i in range(2))
        saved_goals = guard_client.planners.save_retirement_goals(list(goal_gen))
        assert len(json.loads(saved_goals.data["receivedPayload"]["goals"])) == 2
        with pytest.raises(EmpowerConfigurationError, match="single mapping"):
            guard_client.planners.save_retirement_goals({"name": "Bad"})  # type: ignore[arg-type]

        # Runtime enum validation & quantity*price overflow
        with pytest.raises(EmpowerConfigurationError, match="BalanceNature"):
            guard_client.accounts.create_manual_account(
                name="Bad",
                account_type="CASH",
                balance=Decimal("1.00"),
                nature="ASSET",  # type: ignore[arg-type]
            )
        with pytest.raises(EmpowerConfigurationError, match="supported range"):
            guard_client.investments.add_manual_holding(
                user_account_id=1001,
                ticker="BIG",
                description="Huge",
                quantity=Decimal("1E+20"),
                price=Decimal("1E+20"),
            )
