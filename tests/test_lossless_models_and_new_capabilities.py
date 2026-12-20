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
    CategoryKind,
    ContactPriority,
    CookieIsolation,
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
    extract_routes_from_js_text,
    infer_route_safety,
    serialize_model,
)
from personal_capital.cli import main as cli_main
from personal_capital.domain._validation import parse_split_spec_mapping
from personal_capital.models import (
    parse_account_balances_history,
    parse_accounts_snapshot,
    parse_emergency_fund,
    parse_holdings_snapshot,
    parse_net_worth_history,
    parse_performance_snapshot,
    parse_quotes_snapshot,
    parse_transactions_snapshot,
    parse_user_budget,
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


def test_codjiflo_round1_regressions(tmp_path: Path) -> None:
    # 1. Zero aggregateBalance ("0.00" or 0) preserved without falsy-Decimal drop
    bal_hist = parse_account_balances_history(
        {
            "histories": [
                {
                    "date": "2026-12-19",
                    "balances": {"1001": "50.00", "1002": "-50.00", "aggregateBalance": "0.00"},
                }
            ]
        }
    )
    assert bal_hist.latest_aggregate_balance == Decimal("0.00")
    assert bal_hist.daily_aggregates == ((date(2026, 12, 19), Decimal("0.00")),)

    # 2 & 3. Blank username_hint isolates cookies; legacy 920 preserves them for same user
    blank_store = SessionStore(tmp_path / "blank_hint.json")
    future_exp = int(time.time()) + 86400 * 30
    blank_store.save(
        SessionState(
            csrf="stale-csrf",
            cookies=(
                CookieRecord(
                    name="PMData",
                    value="user-a-device",
                    domain=".empower-retirement.com",
                    expires_epoch=future_exp,
                ),
            ),
            username_hint="",
        )
    )
    observed_blank: list[set[str]] = []

    def blank_responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/api/login/querySession"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader": {"success": false, "authLevel": "NONE"}}',
                url=req.url,
            )
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            observed_blank.append({c.name for c in blank_tr.export_cookies()})
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success": true, "idToken": "jwt-b"}',
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=(
                '{"spHeader": {"success": true, "authLevel": "SESSION_AUTHENTICATED", '
                '"csrf": "b-csrf"}}'
            ),
            url=req.url,
        )

    blank_tr = ReplayTransport(stub_handler=blank_responder)
    AuthService(RpcClient(blank_tr), session_store=blank_store).authenticate(
        Credentials(username="user_b@example.test", password="pw"),
        flow=AuthFlowKind.UNIFIED_MYERIRA,
    )
    assert observed_blank == [set()]

    # Legacy flow uses SHARED_JAR on landing GET and preserves cookies across Code 920 migration
    mig_store = SessionStore(tmp_path / "mig_bound.json")
    mig_store.save(
        SessionState(
            csrf="stale",
            cookies=(
                CookieRecord(
                    name="PMData",
                    value="alice-device",
                    domain=".empower-retirement.com",
                    expires_epoch=future_exp,
                ),
            ),
            username_hint="alice@example.test",
        )
    )
    landing_isolations: list[CookieIsolation] = []
    mig_myerira_cookies: list[set[str]] = []

    def mig_responder(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/api/login/querySession"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader": {"success": false, "authLevel": "NONE"}}',
                url=req.url,
            )
        if req.url.endswith("/page/login/goHome"):
            landing_isolations.append(req.cookie_isolation)
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "text/html"},
                text="<script>window.csrf = 'land-csrf';</script>",
                url=req.url,
            )
        if req.url.endswith("/api/login/identifyUser"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=(
                    '{"spHeader": {"success": false, "errors": '
                    '[{"code": 920, "message": "migrated"}]}}'
                ),
                url=req.url,
            )
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            mig_myerira_cookies.append({c.name for c in mig_tr.export_cookies()})
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success": true, "idToken": "jwt-mig"}',
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=(
                '{"spHeader": {"success": true, "authLevel": "SESSION_AUTHENTICATED", '
                '"csrf": "mig-csrf"}}'
            ),
            url=req.url,
        )

    mig_tr = ReplayTransport(stub_handler=mig_responder)
    AuthService(RpcClient(mig_tr), session_store=mig_store).authenticate(
        Credentials(username="alice@example.test", password="pw"),
        flow=AuthFlowKind.LEGACY_IDENTIFY,
    )
    assert landing_isolations == [CookieIsolation.SHARED_JAR]
    assert mig_myerira_cookies == [{"PMData"}]

    # 4. Excluded split with user tags populates customTags.userTags
    with _build_extended_stub(MutationPolicy.LIVE_WRITE) as client:
        rec = client.transactions.update_transaction_splits(
            9001,
            [
                TransactionSplitSpec(
                    amount=Decimal("10.00"),
                    category_id=14,
                    tags=("work", 71),
                    cash_manager_inclusion=CashManagerInclusion.EXCLUDED,
                )
            ],
        )
        encoded_sp = json.loads(rec.data["receivedPayload"]["splits"])[0]
        assert encoded_sp["customTags"] == {
            "systemTags": [SYSTEM_TAG_EXCLUDE_CASH_MANAGER],
            "userTags": ["work", 71],
        }

        # 13. save_emergency_fund with empty linked_account_ids=[] sends ""
        ef_unlink = client.planners.save_emergency_fund(
            goal_amount=Decimal("10000.00"),
            linked_account_ids=[],
        )
        assert ef_unlink.data["receivedPayload"]["linkedUserAccountIdList"] == ""

    # 5, 6, 7. Split category doesn't clobber parent CategoryKind; stringified "100003" systemTag;
    # unmapped response "code" field is NOT redacted
    tx_snap = parse_transactions_snapshot(
        {
            "transactions": [
                {
                    # Newer split row sorts BEFORE older parent row with categoryId=15
                    "userTransactionId": 9202,
                    "userAccountId": 1001,
                    "transactionDate": "2026-12-19",
                    "description": "Newer Split",
                    "categoryId": 14,
                    "categoryName": "General",
                    "categoryType": "EXPENSE",
                    "amount": "50.00",
                    "splits": [
                        {
                            "userTransactionId": 92021,
                            "amount": "50.00",
                            "categoryId": 15,
                            "customTags": {"systemTags": ["100003"], "userTags": []},
                        }
                    ],
                    "code": "ISO-OK",
                },
                {
                    "userTransactionId": 9201,
                    "userAccountId": 1001,
                    "transactionDate": "2026-12-18",
                    "description": "Older Groceries",
                    "categoryId": 15,
                    "categoryName": "Groceries",
                    "categoryType": "EXPENSE",
                    "amount": "20.00",
                },
            ]
        }
    )
    cat_15 = next(c for c in tx_snap.categories if c.category_id == 15)
    assert cat_15.kind == CategoryKind.EXPENSE
    assert tx_snap.transactions[0].splits[0].category_name == "Groceries"
    assert tx_snap.transactions[0].splits[0].cash_manager_inclusion == CashManagerInclusion.EXCLUDED
    assert tx_snap.transactions[0].extra_fields["code"] == "ISO-OK"

    # 8 & 9. Shared parse_split_spec_mapping handles null description, categoryId fallback, bad tags
    parsed_sp = parse_split_spec_mapping(
        {
            "amount": "12.50",
            "category_id": None,
            "categoryId": 15,
            "description": None,
            "cash_manager_inclusion": "   ",
        }
    )
    assert parsed_sp.category_id == 15
    assert parsed_sp.description == ""
    assert parsed_sp.cash_manager_inclusion is None
    with pytest.raises(EmpowerConfigurationError, match=r"split\.tags"):
        parse_split_spec_mapping({"amount": "10.00", "category_id": 15, "tags": "not-a-list"})

    # 10 & 11. parse_emergency_fund null top-level + linkedAccounts extras; parse_user_budget merge
    ef_nulls = parse_emergency_fund(
        {
            "goalGuid": None,
            "targetAmount": "",
            "goal": {
                "goalGuid": "EF-REAL",
                "targetAmount": "25000.00",
                "depositedAmount": "500.00",
            },
            "linkedAccounts": {
                "lastRefreshed": 1700000000000,
                "aggregateBalance": "500.00",
                "userAccounts": [{"userAccountId": 1001, "nickname": "Vault"}],
            },
        }
    )
    assert ef_nulls.goal_guid == "EF-REAL"
    assert ef_nulls.target_amount == Decimal("25000.00")
    assert ef_nulls.extra_fields["linkedAccounts"]["aggregateBalance"] == "500.00"
    assert ef_nulls.extra_fields["linkedAccounts"]["userAccounts"][0]["nickname"] == "Vault"

    ub_nested = parse_user_budget(
        {
            "userGuid": "TOP-USER",
            "topMeta": "kept",
            "userBudget": {"userBudgetGuid": "UB-9", "amount": "3200.00"},
        }
    )
    assert ub_nested.user_guid == "TOP-USER"
    assert ub_nested.user_budget_guid == "UB-9"
    assert ub_nested.extra_fields == {"topMeta": "kept"}
    assert "userGuid" in ub_nested.raw

    # 12 & 15. MCP negative category_id rejected; get_emergency_fund_and_debt fails before RPC
    rpc_counter = 0

    def counting_factory(policy: MutationPolicy) -> EmpowerClient:
        def count_resp(req: HttpRequest) -> HttpResponse:
            nonlocal rpc_counter
            rpc_counter += 1
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_envelope({}),
                url=req.url,
            )

        return EmpowerClient(ReplayTransport(stub_handler=count_resp), mutation_policy=policy)

    guard_mcp = create_mcp_server(
        client_factory=counting_factory,
        max_mutation_policy=MutationPolicy.LIVE_WRITE,
        session_path=tmp_path / "g_sess.json",
        circuit_state_path=tmp_path / "g_cb.json",
    )

    async def _check_mcp_guards() -> None:
        with pytest.raises(ToolError, match="start_date"):
            await guard_mcp.call_tool(
                "get_emergency_fund_and_debt",
                {"start_date": "2026-01-01"},
            )
        assert rpc_counter == 0
        with pytest.raises(ToolError, match="positive integer"):
            await guard_mcp.call_tool(
                "manage_category_budget",
                {
                    "action": "update",
                    "budget_id": "CB-1",
                    "amount": "500.00",
                    "category_id": -5,
                    "execution_mode": "live_write",
                },
            )
        assert rpc_counter == 0

    anyio.run(_check_mcp_guards)

    # 14. Discovery 5-segment quoted routes & enrollment/submit forbidden inference
    assert (
        infer_route_safety("/empower/sps/enrollment/v1/submitV2")
        == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT
    )
    assert (
        infer_route_safety("/pcbaccount/captureAccountDetails3")
        == EndpointSafety.FORBIDDEN_MONEY_MOVEMENT
    )
    extracted_5 = extract_routes_from_js_text('const S = "empower/sps/enrollment/v1/submit";')
    assert "/empower/sps/enrollment/v1/submit" in extracted_5

    # 16, 17, 18. Quotes non-caret DJI/IXIC list row & NaN last_price; scrubber originalAccountName
    q_edge = parse_quotes_snapshot(
        {
            "histories": [{"date": "2026-12-19", "DJI": "3.50", "IXIC": "4.20"}],
            "latestQuotes": [
                {"ticker": "^VIX", "last": "NaN", "change": "0", "percentChange": "0"}
            ],
        }
    )
    assert q_edge.portfolio_vs_benchmark[0].dow_jones_percent == Decimal("3.50")
    assert q_edge.portfolio_vs_benchmark[0].nasdaq_percent == Decimal("4.20")
    assert q_edge.market_quotes[0].ticker == "^VIX"
    assert q_edge.market_quotes[0].last_price is None

    scrubbed_acct = FixtureScrubber().scrub_value({"originalAccountName": "Checking 9876"})
    assert "9876" not in scrubbed_acct["originalAccountName"]


def test_codjiflo_round2_regressions(tmp_path: Path) -> None:
    future_exp = int(time.time()) + 86400 * 30
    past_exp = int(time.time()) - 3600

    # [16] Split wire encoding rejects bare-string tags="" and always syncs customTags
    with _build_extended_stub(MutationPolicy.LIVE_WRITE) as client:
        with pytest.raises(EmpowerConfigurationError, match="not a bare str"):
            client.transactions.update_transaction_splits(
                9001,
                [TransactionSplitSpec(amount=Decimal("10.00"), category_id=14, tags="")],  # type: ignore[arg-type]
            )
        rec = client.transactions.update_transaction_splits(
            9001,
            [
                TransactionSplitSpec(
                    amount=Decimal("15.00"),
                    category_id=14,
                    tags=("work", 71),
                ),
                TransactionSplitSpec(
                    amount=Decimal("5.00"),
                    category_id=15,
                    cash_manager_inclusion=CashManagerInclusion.INCLUDED,
                ),
            ],
        )
        sp_wire = json.loads(rec.data["receivedPayload"]["splits"])
        assert sp_wire[0]["customTags"] == {"systemTags": [], "userTags": ["work", 71]}
        assert sp_wire[1]["includeInCashManager"] is True
        assert sp_wire[1]["customTags"] == {"systemTags": [], "userTags": []}

    # [17] FixtureScrubber scrubs accountRef, userAccounts, and list/dict linkedAccounts
    scrubber = FixtureScrubber()
    scrubber.register_loaded_synthetic_ids(
        {
            "accountRef": 100001,
            "userAccounts": [100002],
            "linkedAccounts": {"userAccounts": [{"userAccountId": 100005}]},
        }
    )
    scrubbed_refs = scrubber.scrub_value(
        {
            "accountRef": 777001,
            "userAccounts": [777001, 777002],
            "linkedAccounts": [777001, 777003],
            "nestedWrapper": {
                "linkedAccounts": {"userAccounts": [{"userAccountId": 777003, "email": "x@y.com"}]}
            },
        }
    )
    assert scrubbed_refs["accountRef"] == 100006
    assert scrubbed_refs["userAccounts"] == [100006, 100007]
    assert scrubbed_refs["linkedAccounts"] == [100006, 100008]
    assert (
        scrubbed_refs["nestedWrapper"]["linkedAccounts"]["userAccounts"][0]["userAccountId"]
        == 100008
    )
    assert (
        scrubbed_refs["nestedWrapper"]["linkedAccounts"]["userAccounts"][0]["email"]
        == "user@example.test"
    )

    # [18] Direct start_login filters JSESSIONID/expired cookies and stamps MYERIRA domain
    observed_direct_cookies: list[tuple[CookieRecord, ...]] = []

    def direct_myerira_resp(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            observed_direct_cookies.append(direct_tr.export_cookies())
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success": true, "idToken": "jwt-direct"}',
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=(
                '{"spHeader": {"success": true, "authLevel": "SESSION_AUTHENTICATED", '
                '"csrf": "direct-csrf"}}'
            ),
            url=req.url,
        )

    direct_tr = ReplayTransport(stub_handler=direct_myerira_resp)
    direct_rpc = RpcClient(direct_tr, base_url="https://home.personalcapital.com")
    direct_auth = AuthService(direct_rpc, session_store=SessionStore(tmp_path / "direct.json"))
    direct_auth.start_login(
        Credentials(username="alice@example.test", password="pw"),
        flow=AuthFlowKind.AUTO,
        persistent_cookies=(
            CookieRecord(name="JSESSIONID", value="stale"),
            CookieRecord(name="OLD_PM", value="exp", expires_epoch=past_exp),
            CookieRecord(name="PMData", value="domainless-device", expires_epoch=future_exp),
        ),
    )
    assert len(observed_direct_cookies) == 1
    assert [(c.name, c.domain) for c in observed_direct_cookies[0]] == [
        ("PMData", ".empower-retirement.com")
    ]

    # Also check legacy -> Code 920 migration stamps domain-less cookie to .empower-retirement.com
    mig920_cookies: list[tuple[CookieRecord, ...]] = []

    def mig920_resp(req: HttpRequest) -> HttpResponse:
        if req.url.endswith("/page/login/goHome"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "text/html"},
                text="<script>window.csrf = 'legacy-csrf';</script>",
                url=req.url,
            )
        if req.url.endswith("/api/login/identifyUser"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"spHeader": {"success": false, "errors": [{"code": 920, "message": "m"}]}}',
                url=req.url,
            )
        if req.url.endswith("/api/auth/multiauth/noauth/authenticate"):
            mig920_cookies.append(mig920_tr.export_cookies())
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"success": true, "idToken": "jwt-920"}',
                url=req.url,
            )
        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=(
                '{"spHeader": {"success": true, "authLevel": "SESSION_AUTHENTICATED", '
                '"csrf": "c920"}}'
            ),
            url=req.url,
        )

    mig920_tr = ReplayTransport(stub_handler=mig920_resp)
    mig920_rpc = RpcClient(mig920_tr, base_url="https://home.personalcapital.com")
    AuthService(mig920_rpc, session_store=SessionStore(tmp_path / "m920.json")).start_login(
        Credentials(username="alice@example.test", password="pw"),
        flow=AuthFlowKind.LEGACY_IDENTIFY,
        persistent_cookies=(
            CookieRecord(name="JSESSIONID", value="stale"),
            CookieRecord(name="PMData", value="domainless-920", expires_epoch=future_exp),
        ),
    )
    assert [(c.name, c.domain) for c in mig920_cookies[0]] == [
        ("PMData", ".empower-retirement.com")
    ]

    # [19] Quotes YOU row with NaN/missing change does not clobber latestPortfolio
    quotes_nan = parse_quotes_snapshot(
        {
            "latestPortfolio": {"last": "1250.50", "change": "15.25", "percentChange": "1.23"},
            "latestQuotes": [{"ticker": "YOU", "last": "NaN", "change": "NaN"}],
        }
    )
    assert quotes_nan.you_last == Decimal("1250.50")
    assert quotes_nan.you_change == Decimal("15.25")
    assert quotes_nan.you_percent_change == Decimal("1.23")

    # [20] Unmapped extra_fields preserve non-secret email/phone strings while scrubbing tokens/SSNs
    prof_extra = parse_user_profile(
        {
            "userGuid": "U-1",
            "advisorContactNote": "Reach advisor@empower.example or (555) 234-5678",
            "leakedHeader": "Bearer secret.jwt.value and 123-45-6789",
            "idToken": "raw-secret-jwt",
        }
    )
    assert (
        prof_extra.extra_fields["advisorContactNote"]
        == "Reach advisor@empower.example or (555) 234-5678"
    )
    assert "secret.jwt.value" not in prof_extra.extra_fields["leakedHeader"]
    assert "123-45-6789" not in prof_extra.extra_fields["leakedHeader"]
    assert prof_extra.extra_fields["idToken"] == "***REDACTED***"

    # [21] EmergencyFund supports list-shaped linkedAccounts, 0 userAccountId, and scalar redaction
    ef_list_linked = parse_emergency_fund(
        {
            "goalGuid": "EF-LIST",
            "targetAmount": "10000.00",
            "linkedAccounts": [{"userAccountId": 1001}, {"userAccountId": 0, "accountId": 1002}],
        }
    )
    assert ef_list_linked.linked_user_account_ids == (1001, 1002)
    ef_scalar_linked = parse_emergency_fund(
        {
            "goalGuid": "EF-SCALAR",
            "targetAmount": "10000.00",
            "linkedAccounts": "UNLINKED Bearer secret.ef.tok",
        }
    )
    assert "secret.ef.tok" not in ef_scalar_linked.extra_fields["linkedAccounts"]
    ef_nonlist_ua = parse_emergency_fund(
        {
            "goalGuid": "EF-NONLIST-UA",
            "targetAmount": "10000.00",
            "linkedAccounts": {"userAccounts": "PENDING_LINK"},
        }
    )
    assert ef_nonlist_ua.extra_fields["linkedAccounts"]["userAccounts"] == "PENDING_LINK"

    # [22] Split child category fallback ("category") parsed and consumed from extra_fields
    tx_cat_fb = parse_transactions_snapshot(
        {
            "transactions": [
                {
                    "userTransactionId": 9301,
                    "userAccountId": 1001,
                    "transactionDate": "2026-12-19",
                    "description": "Split Fallback",
                    "amount": "20.00",
                    "splits": [
                        {
                            "userTransactionId": 93011,
                            "amount": "20.00",
                            "categoryId": 99,
                            "category": "Inline Split Category",
                        }
                    ],
                }
            ]
        }
    )
    sp_child = tx_cat_fb.transactions[0].splits[0]
    assert sp_child.category_name == "Inline Split Category"
    assert "category" not in sp_child.extra_fields

    # [23] MCP call_cataloged_rpc blocks /delegate/* endpoints
    delegate_mcp = create_mcp_server(
        client_factory=_build_extended_stub,
        max_mutation_policy=MutationPolicy.LIVE_WRITE,
        session_path=tmp_path / "d_sess.json",
        circuit_state_path=tmp_path / "d_cb.json",
    )

    async def _check_delegate_blocked() -> None:
        with pytest.raises(ToolError):
            await delegate_mcp.call_tool(
                "call_cataloged_rpc",
                {"endpoint": "/delegate/getPersonDelegates", "execution_mode": "read_only"},
            )

    anyio.run(_check_delegate_blocked)

    # [24] parse_split_spec_mapping supports scientific-notation float/Decimal and int amounts
    sp_sci = parse_split_spec_mapping({"amount": 0.00001, "category_id": 14})
    assert sp_sci.amount == Decimal("0.00001")
    sp_dec_exp = parse_split_spec_mapping({"amount": Decimal("0.0000000"), "category_id": 14})
    assert sp_dec_exp.amount == Decimal("0.0000000")
    sp_int = parse_split_spec_mapping({"amount": 25, "category_id": 14, "tags": ["work", 7]})
    assert sp_int.amount == Decimal(25)
    assert sp_int.tags == ("work", 7)
    with pytest.raises(EmpowerConfigurationError, match="finite decimal"):
        parse_split_spec_mapping({"amount": float("nan"), "category_id": 14})

    # [25] AccountBalancesHistory preserves day.aggregateBalance even when balances is absent
    hist_agg_only = parse_account_balances_history(
        {
            "histories": [
                {"date": "2026-12-18", "aggregateBalance": "100.00"},
                {"date": "2026-12-19", "aggregateBalance": "125.50", "balances": None},
            ]
        }
    )
    assert hist_agg_only.balances == ()
    assert hist_agg_only.daily_aggregates == (
        (date(2026, 12, 18), Decimal("100.00")),
        (date(2026, 12, 19), Decimal("125.50")),
    )
    assert hist_agg_only.latest_date == date(2026, 12, 19)
    assert hist_agg_only.latest_aggregate_balance == Decimal("125.50")

    hist_newer_agg = parse_account_balances_history(
        {
            "histories": [
                {"date": "2026-12-18", "balances": {"1001": "80.00"}},
                {"date": "2026-12-19", "aggregateBalance": "125.50", "balances": None},
            ]
        }
    )
    assert hist_newer_agg.latest_date == date(2026, 12, 19)
    assert hist_newer_agg.latest_aggregate_balance == Decimal("125.50")

    # [26] merge_nested_record overrides empty top-level [] / {} containers with nested values
    ub_empty_top = parse_user_budget(
        {
            "userAccountIds": [],
            "userBudget": {
                "userBudgetGuid": "UB-MERGED",
                "amount": "3500.00",
                "userAccountIds": [1001, 1002],
            },
        }
    )
    assert ub_empty_top.user_account_ids == (1001, 1002)
