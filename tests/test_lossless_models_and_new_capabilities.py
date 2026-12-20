"""Tests for lossless domain models, split/recurring transactions, budgets, planners, CLI & MCP."""

from __future__ import annotations

import json
import time
from datetime import date
from decimal import Decimal
from typing import TYPE_CHECKING, Any

import anyio
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from personal_capital import (
    SYSTEM_TAG_EXCLUDE_CASH_MANAGER,
    AccountCapabilityFlag,
    AuthFlowKind,
    AuthService,
    BudgetMigrationState,
    CashManagerInclusion,
    ContactPriority,
    CookieRecord,
    Credentials,
    CreditDebitKind,
    DuplicateState,
    EmpowerClient,
    EmpowerConfigurationError,
    EndpointSafety,
    FixtureScrubber,
    HoldingPositionFlag,
    MutationBlockedError,
    MutationPolicy,
    RawFieldInclusion,
    ReplayTransport,
    RpcClient,
    SessionState,
    SessionStore,
    TransactionAccountingFlag,
    TransactionEditState,
    TransactionSplitSpec,
    TransactionSplitState,
    create_mcp_server,
    infer_route_safety,
    serialize_model,
)
from personal_capital.cli import main as cli_main
from personal_capital.models import (
    parse_accounts_snapshot,
    parse_emergency_fund,
    parse_holdings_snapshot,
    parse_net_worth_history,
    parse_performance_snapshot,
    parse_quotes_snapshot,
    parse_transactions_snapshot,
    parse_user_profile,
)
from personal_capital.transport.protocol import HttpRequest, HttpResponse

if TYPE_CHECKING:
    from pathlib import Path

    from _pytest.capture import CaptureFixture


def _envelope(sp_data: dict[str, Any] | list[Any]) -> str:
    return json.dumps(
        {
            "spHeader": {
                "success": True,
                "authLevel": "SESSION_AUTHENTICATED",
                "csrf": "csrf-lossless-1",
                "SP_HEADER_VERSION": 50,
            },
            "spData": sp_data,
        }
    )


def test_lossless_transactions_splits_custom_tags_and_serialization() -> None:
    sp_data: dict[str, Any] = {
        "startDate": "2026-12-01",
        "endDate": "2026-12-19",
        "moneyIn": "250.00",
        "moneyOut": "100.00",
        "netCashflow": "150.00",
        "summaryVendorNote": "kept",
        "transactions": [
            {
                "userTransactionId": 9101,
                "userAccountId": 1001,
                "accountId": "ACC-1001",
                "transactionDate": "2026-12-18",
                "accountName": "Checking",
                "description": "Big Box Store",
                "originalDescription": "BIG BOX #1234",
                "simpleDescription": "Big Box",
                "merchant": "Big Box",
                "merchantId": "M-55",
                "merchantType": "RETAIL",
                "categoryId": 14,
                "categoryName": "General Merchandise",
                "categoryType": "EXPENSE",
                "originalCategoryId": 99,
                "transactionType": "Purchase",
                "transactionTypeId": 4,
                "subType": "POS",
                "investmentType": "EQUITY",
                "amount": "100.00",
                "runningBalance": "2400.50",
                "memo": "Split household & excluded gift",
                "catKeyword": "bigbox",
                "checkNumber": "1042",
                "isCashOut": True,
                "isSpending": True,
                "isDebit": True,
                "isEdited": True,
                "status": "posted",
                "customTags": {
                    "userTags": [71, {"tagId": 72, "tagName": "holiday"}],
                    "systemTags": [],
                },
                # Live Empower quirk: hasSplits can be None even when splits[] is populated!
                "hasSplits": None,
                "splits": [
                    {
                        "userTransactionId": 91011,
                        "amount": 60.0,
                        "categoryId": 15,
                        "description": "Groceries portion",
                        "customTags": {"userTags": [71], "systemTags": []},
                    },
                    {
                        "userTransactionId": 91012,
                        "amount": 40.0,
                        "categoryId": 16,
                        "customTags": {
                            "userTags": [],
                            "systemTags": [SYSTEM_TAG_EXCLUDE_CASH_MANAGER],
                        },
                        "futureSplitField": "preserved",
                    },
                ],
                "futureTxnField": "v2027",
                "csrf": "should-be-redacted",
            },
            {
                # Refund edge case: both isCashIn and isSpending True simultaneously
                "userTransactionId": 9102,
                "userAccountId": 1001,
                "transactionDate": "2026-12-19",
                "accountName": "Checking",
                "description": "Store Refund",
                "categoryId": 15,
                "categoryName": "Groceries",
                "categoryType": "EXPENSE",
                "amount": "25.00",
                "isCashIn": True,
                "isSpending": True,
                "isCredit": True,
                "isDuplicate": True,
                "status": "posted",
            },
        ],
    }

    snap = parse_transactions_snapshot(
        sp_data,
        category_names={16: "Gifts"},
        tag_names={71: "reimbursable"},
    )
    assert snap.summary.start_date == date(2026, 12, 1)
    assert snap.summary.end_date == date(2026, 12, 19)
    assert snap.summary.extra_fields == {"summaryVendorNote": "kept"}

    # Categories include parent (14), sibling (15), and split-only category (16)
    cat_by_id = {c.category_id: c.name for c in snap.categories}
    assert cat_by_id == {14: "General Merchandise", 15: "Groceries", 16: "Gifts"}

    refund_txn, split_txn = snap.transactions
    assert refund_txn.user_transaction_id == 9102
    assert refund_txn.credit_debit == CreditDebitKind.CREDIT
    assert refund_txn.duplicate_state == DuplicateState.DUPLICATE
    assert set(refund_txn.accounting_flags) == {
        TransactionAccountingFlag.CASH_IN,
        TransactionAccountingFlag.SPENDING,
        TransactionAccountingFlag.CREDIT,
    }
    assert refund_txn.split_state == TransactionSplitState.UNSPLIT
    assert refund_txn.splits == ()

    assert split_txn.user_transaction_id == 9101
    assert split_txn.split_state == TransactionSplitState.SPLIT
    assert split_txn.account_id == "ACC-1001"
    assert split_txn.merchant_type == "RETAIL"
    assert split_txn.investment_type == "EQUITY"
    assert split_txn.original_category_id == 99
    assert split_txn.transaction_type_id == 4
    assert split_txn.running_balance == Decimal("2400.50")
    assert split_txn.memo == "Split household & excluded gift"
    assert split_txn.category_keyword == "bigbox"
    assert split_txn.check_number == "1042"
    assert split_txn.credit_debit == CreditDebitKind.DEBIT
    assert split_txn.edit_state == TransactionEditState.USER_EDITED
    assert split_txn.user_tag_ids == (71, 72)
    assert split_txn.tags == ("holiday", "reimbursable")
    assert split_txn.extra_fields["futureTxnField"] == "v2027"
    assert split_txn.extra_fields["csrf"] == "***REDACTED***"

    assert len(split_txn.splits) == 2
    sp_groc, sp_gift = split_txn.splits
    assert sp_groc.user_transaction_id == 91011
    assert sp_groc.amount == Decimal("60.0")
    assert sp_groc.category_id == 15
    assert sp_groc.category_name == "Groceries"  # Backfilled from sibling row 9102!
    assert sp_groc.cash_manager_inclusion == CashManagerInclusion.INCLUDED
    assert sp_groc.tags == ("reimbursable",)

    assert sp_gift.user_transaction_id == 91012
    assert sp_gift.amount == Decimal("40.0")
    assert sp_gift.category_id == 16
    assert sp_gift.category_name == "Gifts"  # Resolved from category_names!
    assert sp_gift.cash_manager_inclusion == CashManagerInclusion.EXCLUDED
    assert sp_gift.system_tag_ids == (SYSTEM_TAG_EXCLUDE_CASH_MANAGER,)
    assert sp_gift.extra_fields == {"futureSplitField": "preserved"}

    # Verify OMIT_RAW serialization keeps splits, tags, accounting_flags, and extra_fields
    serialized = serialize_model(split_txn, raw_inclusion=RawFieldInclusion.OMIT_RAW)
    assert "raw" not in serialized
    assert serialized["split_state"] == "split"
    assert len(serialized["splits"]) == 2
    assert serialized["splits"][0]["category_name"] == "Groceries"
    assert serialized["splits"][1]["cash_manager_inclusion"] == "excluded"
    assert serialized["extra_fields"]["futureTxnField"] == "v2027"


def test_lossless_accounts_histories_investments_quotes_and_profile_parsers() -> None:
    acct_snap = parse_accounts_snapshot(
        {
            "netWorth": "500000.00",
            "assets": "510000.00",
            "liabilities": "10000.00",
            "totalCash": "50000.00",
            "totalInvestment": "460000.00",
            "totalCreditCard": "10000.00",
            "totalOtherAssets": "0.00",
            "totalOtherLiabilities": "0.00",
            "accounts": [
                {
                    "userAccountId": 1001,
                    "accountId": "EXT-1",
                    "name": "401k",
                    "originalAccountName": "EMPOWER 401K",
                    "firmName": "Empower",
                    "originalFirmName": "Empower Retirement",
                    "accountTypeNew": "401K",
                    "accountTypeSubtype": "ROTH",
                    "accountTypeGroup": "RETIREMENT",
                    "productType": "401K",
                    "balance": "460000.00",
                    "createdDate": 1700000000000,
                    "siteId": "991",
                    "userSiteId": 4422,
                    "aggregatingInstitutionId": "INST-7",
                    "maskedAccountNumber": "xxxx4321",
                    "nextAction": "NONE",
                    "isOnUs": True,
                    "isTaxDeferredOrNonTaxable": True,
                    "isPlaidAccount": True,
                    "vendorExtension": 42,
                }
            ],
        }
    )
    acct = acct_snap.accounts[0]
    assert acct_snap.summary.networth == Decimal("500000.00")
    assert acct.original_name == "EMPOWER 401K"
    assert acct.original_firm_name == "Empower Retirement"
    assert acct.account_type_subtype == "ROTH"
    assert acct.site_id == "991"
    assert acct.user_site_id == 4422
    assert acct.aggregating_institution_id == "INST-7"
    assert acct.masked_account_number == "xxxx4321"
    assert acct.created_at is not None
    assert acct.capabilities == (
        AccountCapabilityFlag.ON_US,
        AccountCapabilityFlag.TAX_DEFERRED_OR_NON_TAXABLE,
        AccountCapabilityFlag.PLAID_ACCOUNT,
    )
    assert acct.extra_fields == {"vendorExtension": 42}

    nw = parse_net_worth_history(
        {
            "startDate": "2026-12-18",
            "endDate": "2026-12-19",
            "networthSummary": {
                "dateRangeChange": "1000.00",
                "dateRangePercentageChange": "0.2",
                "dateRangeCashChange": "200.00",
                "dateRangeInvestmentChange": "800.00",
            },
            "networthHistories": [
                {
                    "date": "2026-12-19",
                    "networth": "500000.00",
                    "totalAssets": "510000.00",
                    "totalLiabilities": "10000.00",
                    "totalOtherAssets": "1234.56",
                    "cashChange": "200.00",
                    "investmentChange": "800.00",
                }
            ],
        }
    )
    assert nw.start_date == date(2026, 12, 18)
    assert nw.cash_change == Decimal("200.00")
    assert nw.investment_change == Decimal("800.00")
    assert nw.entries[0].total_other_assets == Decimal("1234.56")
    assert nw.entries[0].cash_change == Decimal("200.00")

    holdings_snap = parse_holdings_snapshot(
        {
            "holdingsTotalValue": "1000.00",
            "holdings": [
                {
                    "userAccountId": 1001,
                    "ticker": "CASH",
                    "originalTicker": "USD_CASH",
                    "description": "Cash Sweep",
                    "firmName": "Empower",
                    "holdingType": "CASH",
                    "type": "MONEY_MARKET",
                    "holdingPercentage": "100.0",
                    "quantity": "1000",
                    "price": "1.00",
                    "value": "1000.00",
                    "isCash": True,
                    "isShort": False,
                }
            ],
            "classifications": [
                {
                    "classificationTypeName": "Cash",
                    "percent": "100.0",
                    "value": "1000.00",
                }
            ],
        }
    )
    h0 = holdings_snap.holdings[0]
    assert h0.firm_name == "Empower"
    assert h0.security_type == "MONEY_MARKET"
    assert h0.original_ticker == "USD_CASH"
    assert h0.holding_percentage == Decimal("100.0")
    assert h0.position_flags == (HoldingPositionFlag.CASH,)
    assert holdings_snap.classifications[0].value == Decimal("1000.00")

    perf_snap = parse_performance_snapshot(
        {
            "performanceHistory": [
                {
                    "date": "2026-12-19",
                    "aggregatePerformance": "5.25",
                    "aggregateAnnotation": "ESTIMATED",
                    "compositeInceptionReturn": "42.10",
                    "1001": "5.25",
                    "1001Annotation": "PARTIAL",
                }
            ],
            "accountSummaries": [
                {
                    "userAccountId": 1001,
                    "accountName": "401k",
                    "siteName": "Empower",
                    "currentBalance": "460000.00",
                    "balanceAsOfEndDate": "460000.00",
                    "percentOfTotal": "100.0",
                    "oneDayBalanceValueChange": "500.00",
                    "oneDayBalancePercentageChange": "0.11",
                }
            ],
        }
    )
    agg_pt = next(p for p in perf_snap.investments if p.user_account_id is None)
    assert agg_pt.annotation == "ESTIMATED"
    assert agg_pt.composite_inception_return == Decimal("42.10")
    acct_pt = next(p for p in perf_snap.investments if p.user_account_id == 1001)
    assert acct_pt.annotation == "PARTIAL"
    assert perf_snap.account_summaries[0].site_name == "Empower"
    assert perf_snap.account_summaries[0].one_day_balance_value_change == Decimal("500.00")

    # Live getQuotes shape: latestPortfolio + latestQuotes + list histories with ^DJI / ^IXIC / ^RUT
    quotes_snap = parse_quotes_snapshot(
        {
            "latestPortfolio": {"last": "118.40", "change": "1.25", "percentChange": "1.07"},
            "latestQuotes": [
                {
                    "ticker": "^INX",
                    "longName": "S&P 500",
                    "last": "6150.00",
                    "change": "30.00",
                    "percentChange": "0.49",
                    "bid": "NaN",
                    "volume": "1500000",
                    "date": "2026-12-19",
                }
            ],
            "histories": [
                {
                    "date": "2026-12-19",
                    "YOU": "18.40",
                    "^INX": "16.10",
                    "^DJI": "12.05",
                    "^IXIC": "21.30",
                    "^RUT": "9.80",
                }
            ],
        }
    )
    assert quotes_snap.you_last == Decimal("118.40")
    assert quotes_snap.you_change == Decimal("1.25")
    assert quotes_snap.you_percent_change == Decimal("1.07")
    assert quotes_snap.market_quotes[0].description == "S&P 500"
    assert quotes_snap.market_quotes[0].bid is None
    assert quotes_snap.market_quotes[0].volume == Decimal("1500000")
    pvb0 = quotes_snap.portfolio_vs_benchmark[0]
    assert pvb0.dow_jones_percent == Decimal("12.05")
    assert pvb0.nasdaq_percent == Decimal("21.30")
    assert pvb0.extra_series == {"^RUT": Decimal("9.80")}

    prof = parse_user_profile(
        {
            "realName": {"firstName": "Alex", "middleName": "Q.", "lastName": "Rivera"},
            "contacts": [
                {"type": "EMAIL", "value": "alex@example.test", "primary": True},
                {"type": "PHONE", "value": "555-0100", "primary": False},
            ],
            "tier": "WEALTH",
        },
        header_user_guid="u-guid-1",
    )
    assert prof.middle_name == "Q."
    assert len(prof.contacts) == 2
    assert prof.contacts[0].priority == ContactPriority.PRIMARY
    assert prof.contacts[1].priority == ContactPriority.SECONDARY
    assert prof.extra_fields == {"tier": "WEALTH"}

    ef = parse_emergency_fund(
        {
            "goal": {"goalGuid": "ef-1", "targetAmount": "30000.00", "depositedAmount": "25000.00"},
            "linkedAccounts": {
                "lastRefreshed": 1700000000000,
                "userAccounts": [{"userAccountId": 1001}, 1002],
            },
            "type": "EXTERNAL",
            "userGuid": "u-guid-1",
        }
    )
    assert ef.goal_guid == "ef-1"
    assert ef.target_amount == Decimal("30000.00")
    assert ef.deposited_amount == Decimal("25000.00")
    assert ef.linked_user_account_ids == (1001, 1002)


def _build_extended_stub(policy: MutationPolicy) -> EmpowerClient:
    def responder(req: HttpRequest) -> HttpResponse:
        path = req.url.split("/api", 1)[-1]
        if path == "/recurringTransaction/getRecurringTransactions":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_envelope(
                    {
                        "recurringTransactions": [
                            {
                                "recurringTransactionId": "REC-1",
                                "userAccountId": 1001,
                                "accountName": "Visa",
                                "description": "Cloud Hosting",
                                "merchant": "CloudCo",
                                "categoryId": 18,
                                "categoryName": "Online Services",
                                "amount": "29.99",
                                "frequency": "MONTHLY",
                                "nextDate": "2027-01-05",
                                "lastDate": "2026-12-05",
                            }
                        ]
                    }
                ),
                url=req.url,
            )
        if path == "/userBudget/getUserBudget":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_envelope(
                    {
                        "userBudgetGuid": "UB-1",
                        "userGuid": "U-1",
                        "amount": "4000.00",
                        "userAccountIds": [1001, 1002],
                        "isExistingBudgetMigrated": True,
                    }
                ),
                url=req.url,
            )
        if path == "/categoryBudget/getCategoryBudgets":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_envelope(
                    [
                        {
                            "categoryBudgetId": "CB-1",
                            "categoryId": 15,
                            "categoryName": "Groceries",
                            "amount": "800.00",
                            "spentAmount": "620.50",
                        }
                    ]
                ),
                url=req.url,
            )
        if path == "/emergencyFund/api/getEmergencyFund":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_envelope(
                    {
                        "goal": {
                            "goalGuid": "EF-1",
                            "targetAmount": "36000.00",
                            "depositedAmount": "32000.00",
                        },
                        "userGuid": "U-1",
                    }
                ),
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=_envelope({"endpoint": path, "receivedPayload": dict(req.payload)}),
            url=req.url,
        )

    return EmpowerClient(ReplayTransport(stub_handler=responder), mutation_policy=policy)


def test_new_domain_services_cli_mcp_scrubber_and_safety_blocks(
    tmp_path: Path,
    capsys: CaptureFixture[str],
) -> None:
    with _build_extended_stub(MutationPolicy.LIVE_WRITE) as client:
        rec = client.transactions.list_recurring_transactions()
        assert len(rec) == 1
        assert rec[0].recurring_transaction_id == "REC-1"
        assert rec[0].amount == Decimal("29.99")

        del_rec = client.transactions.delete_recurring_transaction("REC-1")
        assert del_rec.data["receivedPayload"]["recurringTransactionId"] == "REC-1"
        with pytest.raises(EmpowerConfigurationError, match="not bool"):
            client.transactions.delete_recurring_transaction(True)  # type: ignore[arg-type]

        sp_rec = client.transactions.update_transaction_splits(
            9001,
            [
                TransactionSplitSpec(
                    amount=Decimal("30.00"),
                    category_id=14,
                    description="Meal",
                    tags=("work", 71),
                    cash_manager_inclusion=CashManagerInclusion.INCLUDED,
                ),
                TransactionSplitSpec(
                    amount=Decimal("10.00"),
                    category_id=15,
                    description="Reimbursed",
                    cash_manager_inclusion=CashManagerInclusion.EXCLUDED,
                ),
            ],
        )
        wire_splits = json.loads(sp_rec.data["receivedPayload"]["splits"])
        assert wire_splits[0]["tags"] == ["work", 71]
        assert wire_splits[0]["includeInCashManager"] is True
        assert wire_splits[1]["includeInCashManager"] is False
        assert wire_splits[1]["customTags"]["systemTags"] == [SYSTEM_TAG_EXCLUDE_CASH_MANAGER]

        unsp = client.transactions.unsplit_transaction(9001)
        assert unsp.data["receivedPayload"]["splits"] == "[]"

        assert (
            client.transactions.delete_manual_transaction(9001).endpoint
            == "/transaction/deleteManualTransaction"
        )
        assert (
            client.transactions.remove_transaction_image(9001).endpoint
            == "/transaction/removeTransactionImage"
        )
        assert (
            client.transactions.get_recent_transactions_by_accounts(account_ids=[1001])["endpoint"]
            == "/transaction/getRecentTransactionsByAccounts"
        )
        assert (
            client.transactions.get_aggregated_networth_transactions(
                date(2026, 12, 1), date(2026, 12, 19)
            )["endpoint"]
            == "/transaction/getAggregatedNetworthTransactions"
        )

        ub = client.cashflow.get_user_budget()
        assert ub.user_budget_guid == "UB-1"
        assert ub.amount == Decimal("4000.00")
        assert ub.user_account_ids == (1001, 1002)
        assert ub.migration_state == BudgetMigrationState.MIGRATED

        assert (
            client.cashflow.add_user_budget(Decimal("4200.00"), account_ids=[1001]).endpoint
            == "/userBudget/addUserBudget"
        )
        assert (
            client.cashflow.update_user_budget(
                Decimal("4500.00"), user_budget_guid="UB-1", account_ids=[1001, 1002]
            ).endpoint
            == "/userBudget/updateUserBudget"
        )

        cbs = client.cashflow.list_category_budgets()
        assert len(cbs) == 1
        assert cbs[0].budget_id == "CB-1"
        assert cbs[0].spent_amount == Decimal("620.50")
        assert (
            client.cashflow.get_category_budget("CB-1")["endpoint"]
            == "/categoryBudget/getCategoryBudget"
        )
        assert (
            client.cashflow.add_category_budget(category_id=15, amount=Decimal("850.00")).endpoint
            == "/categoryBudget/addCategoryBudget"
        )
        assert (
            client.cashflow.update_category_budget(
                "CB-1", amount=Decimal("900.00"), category_id=15
            ).endpoint
            == "/categoryBudget/updateCategoryBudget"
        )
        assert (
            client.cashflow.delete_category_budget("CB-1").endpoint
            == "/categoryBudget/deleteCategoryBudget"
        )

        ef = client.planners.get_emergency_fund()
        assert ef.goal_guid == "EF-1"
        saved_ef = client.planners.save_emergency_fund(
            goal_amount=Decimal("40000.00"),
            user_guid="U-1",
            goal_guid="EF-1",
            linked_account_ids=[1001, 1002],
            cash_user_account_id=1003,
        )
        assert saved_ef.data["receivedPayload"]["linkedUserAccountIdList"] == "1001,1002"
        assert saved_ef.data["receivedPayload"]["cashUserAccountId"] == "1003"

        assert (
            client.planners.get_user_debt_info(
                start_date=date(2026, 1, 1), end_date=date(2026, 12, 31)
            )["endpoint"]
            == "/userDebt/getUserDebtInfo"
        )
        assert client.planners.get_user_debt_info()["endpoint"] == "/userDebt/getUserDebtInfo"
        with pytest.raises(EmpowerConfigurationError, match="both start_date and end_date"):
            client.planners.get_user_debt_info(start_date=date(2026, 1, 1))

        assert client.planners.get_tax_status()["endpoint"] == "/taxfiling/getTaxStatus"
        assert client.profile.list_delegates()["endpoint"] == "/delegate/getPersonDelegates"
        assert client.profile.list_coach_cards()["endpoint"] == "/message/getCoachCards"

        # Newly cataloged money-movement/rollover/trade routes are structurally FORBIDDEN
        for forbidden_ep in (
            "/rollover/submitRolloverWithCap",
            "/pcbgoal/moveCashGoalBalance",
            "/trades/receiveTrades",
            "/v1/transfercheck/submitTransfers",
            "/empower/sps/enrollment/v1/submit",
        ):
            with pytest.raises(MutationBlockedError) as exc_info:
                client.raw_call(forbidden_ep, {"amount": "100"})
            assert exc_info.value.safety == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT

    assert infer_route_safety("/totp/setup/init") == EndpointSafety.AUTH_FLOW
    assert (
        infer_route_safety("/rollover/submitRolloverWithCap")
        == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT
    )

    # Scrubber anonymizes split child userTransactionId, recurringTransactionId, GUIDs, and lists
    scrubber = FixtureScrubber()
    scrubbed = scrubber.scrub_value(
        {
            "userBudgetGuid": "real-ub-guid",
            "goalGuid": "real-goal-guid",
            "cashUserAccountId": 888111,
            "linkedUserAccountIdList": "888111,888222",
            "recurringTransactionId": 444555,
            "splits": [{"userTransactionId": 777999, "amount": 10.0}],
        }
    )
    assert scrubbed["userBudgetGuid"] == "person-001"
    assert scrubbed["goalGuid"] == "person-002"
    assert scrubbed["cashUserAccountId"] == 100001
    assert scrubbed["linkedUserAccountIdList"] == "100001,100002"
    assert scrubbed["recurringTransactionId"] == 900001
    assert scrubbed["splits"][0]["userTransactionId"] == 900002

    # CLI subcommands for splits, bulk-update, recurring, budgets, and emergency fund / debt
    cli_cases: list[list[str]] = [
        ["transactions", "recurring"],
        ["cashflow", "user-budget"],
        ["cashflow", "category-budgets"],
        ["planners", "emergency-fund"],
        ["planners", "debt-info", "--start", "2026-01-01", "--end", "2026-12-31"],
        [
            "--live-write",
            "transactions",
            "bulk-update",
            "9001",
            "9002",
            "--category-id",
            "14",
            "--tag",
            "batch",
        ],
        [
            "--live-write",
            "transactions",
            "split",
            "9001",
            "--item",
            "25.00:14:Food",
            "--item",
            "15.00:15",
        ],
        [
            "--live-write",
            "transactions",
            "split",
            "9001",
            "--splits-json",
            json.dumps(
                [
                    {
                        "amount": "40.00",
                        "category_id": 14,
                        "description": "JSON split",
                        "cash_manager_inclusion": "excluded",
                    }
                ]
            ),
        ],
        ["--live-write", "transactions", "unsplit", "9001"],
        ["--live-write", "transactions", "delete-manual", "9001"],
        ["--live-write", "transactions", "delete-recurring", "REC-1"],
        ["--live-write", "cashflow", "set-user-budget", "4100.00", "--create"],
        ["--live-write", "cashflow", "set-user-budget", "4200.00", "--budget-guid", "UB-1"],
        [
            "--live-write",
            "cashflow",
            "add-category-budget",
            "--category-id",
            "15",
            "--amount",
            "600",
        ],
        [
            "--live-write",
            "cashflow",
            "update-category-budget",
            "CB-1",
            "--amount",
            "650",
            "--category-id",
            "15",
        ],
        ["--live-write", "cashflow", "delete-category-budget", "CB-1"],
        [
            "--live-write",
            "planners",
            "save-emergency-fund",
            "36000.00",
            "--account-id",
            "1001",
            "--cash-account-id",
            "1002",
        ],
    ]
    for argv in cli_cases:
        rc = cli_main(argv, client_factory=_build_extended_stub)
        assert rc == 0, f"CLI invocation failed: {argv}"
        _ = json.loads(capsys.readouterr().out)

    # CLI validation error paths on split
    assert (
        cli_main(
            ["--dry-run", "transactions", "split", "9001"], client_factory=_build_extended_stub
        )
        == 1
    )
    assert (
        cli_main(
            ["--dry-run", "transactions", "split", "9001", "--item", "badtoken"],
            client_factory=_build_extended_stub,
        )
        == 1
    )
    _ = capsys.readouterr()

    # MCP tools for splits, bulk-update, recurring, budgets, emergency fund, and TOTP/Plaid blocks
    server = create_mcp_server(
        client_factory=_build_extended_stub,
        max_mutation_policy=MutationPolicy.LIVE_WRITE,
        session_path=tmp_path / "mcp_sess.json",
        circuit_state_path=tmp_path / "mcp_cb.json",
    )

    async def _exercise_mcp() -> None:
        for name, args in (
            ("list_recurring_transactions", {}),
            ("get_budgets_summary", {}),
            (
                "get_emergency_fund_and_debt",
                {"start_date": "2026-01-01", "end_date": "2026-12-31"},
            ),
            (
                "bulk_update_transactions",
                {
                    "user_transaction_ids": [9001, 9002],
                    "category_id": 14,
                    "execution_mode": "live_write",
                },
            ),
            (
                "split_transaction",
                {
                    "user_transaction_id": 9001,
                    "splits": [
                        {
                            "amount": "25.00",
                            "category_id": 14,
                            "description": "Half",
                            "tags": ["work"],
                            "cash_manager_inclusion": "excluded",
                        }
                    ],
                    "execution_mode": "live_write",
                },
            ),
            (
                "split_transaction",
                {
                    "user_transaction_id": 9001,
                    "action": "unsplit",
                    "execution_mode": "live_write",
                },
            ),
            (
                "delete_recurring_transaction",
                {"recurring_transaction_id": "REC-1", "execution_mode": "live_write"},
            ),
            (
                "manage_user_budget",
                {"action": "update", "amount": "4500.00", "execution_mode": "live_write"},
            ),
            (
                "manage_category_budget",
                {
                    "action": "create",
                    "category_id": 15,
                    "amount": "750.00",
                    "execution_mode": "live_write",
                },
            ),
            (
                "save_emergency_fund",
                {"goal_amount": "35000.00", "execution_mode": "live_write"},
            ),
        ):
            res = await server.call_tool(name, args)
            assert not getattr(res, "is_error", False), f"MCP tool failed: {name}"

        for blocked in ("/totp/setup", "/plaid/getAuthenticationDetails"):
            with pytest.raises(ToolError):
                await server.call_tool(
                    "call_cataloged_rpc",
                    {"endpoint": blocked, "execution_mode": "read_only"},
                )

    anyio.run(_exercise_mcp)


def test_bound_device_cookie_preservation_and_cross_user_isolation(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "bound_session.json")
    future_exp = int(time.time()) + 86400 * 30
    past_exp = int(time.time()) - 3600
    store.save(
        SessionState(
            csrf="expired-csrf",
            cookies=(
                CookieRecord(
                    name="JSESSIONID",
                    value="expired-jsess",
                    domain=".empower-retirement.com",
                ),
                CookieRecord(
                    name="PMData",
                    value="bound-device-token",
                    domain=".empower-retirement.com",
                    expires_epoch=future_exp,
                ),
                CookieRecord(
                    name="EXPIRED_DEVICE",
                    value="old",
                    domain=".empower-retirement.com",
                    expires_epoch=past_exp,
                ),
            ),
            username_hint="alice@example.test",
        )
    )

    observed_cookie_names_on_reauth: list[set[str]] = []

    def same_user_responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/api/login/querySession"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader": {"success": false, "authLevel": "NONE"}}',
                url=req.url,
            )
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            observed_cookie_names_on_reauth.append({c.name for c in transport.export_cookies()})
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success": true, "idToken": "jwt-bound"}',
                url=req.url,
            )
        if req.url.endswith("/api/credential/authenticateToken"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=json.dumps(
                    {
                        "spHeader": {
                            "success": True,
                            "authLevel": "SESSION_AUTHENTICATED",
                            "csrf": "reauthed-csrf-no-sms",
                        }
                    }
                ),
                url=req.url,
            )
        raise AssertionError(f"Unexpected URL: {req.url}")

    transport = ReplayTransport(stub_handler=same_user_responder)
    svc = AuthService(RpcClient(transport), session_store=store)
    saved = svc.authenticate(
        Credentials(username="alice@example.test", password="pw"),
        flow=AuthFlowKind.UNIFIED_MYERIRA,
    )
    assert saved.csrf == "reauthed-csrf-no-sms"
    # Stale JSESSIONID and EXPIRED_DEVICE stripped; valid PMData preserved for bound-device auth!
    assert observed_cookie_names_on_reauth == [{"PMData"}]

    # Cross-user login must NOT forward alice's PMData cookie to bob!
    bob_observed_cookies: list[set[str]] = []

    def cross_user_responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            bob_observed_cookies.append({c.name for c in bob_transport.export_cookies()})
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success": true, "idToken": "jwt-bob"}',
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=(
                '{"spHeader": {"success": true, "authLevel": "SESSION_AUTHENTICATED", '
                '"csrf": "bob-csrf"}}'
            ),
            url=req.url,
        )

    bob_transport = ReplayTransport(stub_handler=cross_user_responder)
    bob_svc = AuthService(RpcClient(bob_transport), session_store=store)
    bob_saved = bob_svc.authenticate(
        Credentials(username="bob@example.test", password="pw2"),
        flow=AuthFlowKind.UNIFIED_MYERIRA,
    )
    assert bob_saved.csrf == "bob-csrf"
    assert bob_observed_cookies == [set()]
