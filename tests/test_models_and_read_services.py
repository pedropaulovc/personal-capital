"""Unit tests for M2-M3 frozen domain models, wire parsers, read services, and EmpowerClient."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any

import pytest

from personal_capital import (
    AccountCategoryGroup,
    AccountLifecycle,
    AccountNotFoundError,
    AccountOrigin,
    BalanceNature,
    BalancePrecision,
    CashflowDirection,
    CashManagerInclusion,
    CassetteMode,
    CategoryKind,
    CategoryNotFoundError,
    ConsolidationMode,
    CookieRecord,
    EditabilityState,
    EmpowerClient,
    EmpowerConfigurationError,
    MessageReadStatus,
    MutationBlockedError,
    ReplayTransport,
    SessionExpiredError,
    SessionState,
    SessionStore,
    SortOrder,
    SpendingInterval,
    TagNotFoundError,
    TransactionStatus,
)
from personal_capital.transport.protocol import HttpRequest, HttpResponse

if TYPE_CHECKING:
    from pathlib import Path


def _ok_envelope(sp_data: dict[str, Any] | list[Any]) -> str:
    return json.dumps(
        {
            "spHeader": {
                "success": True,
                "authLevel": "SESSION_AUTHENTICATED",
                "csrf": "csrf-read-1",
                "SP_HEADER_VERSION": 25,
            },
            "spData": sp_data,
        }
    )


def _build_full_read_stub() -> ReplayTransport:
    def responder(req: HttpRequest) -> HttpResponse:
        path = req.url.split("/api", 1)[-1]
        if path == "/newaccount/getAccounts2":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "networth": "245000.50",
                        "assets": "250000.50",
                        "liabilities": "5000.00",
                        "cashAccountsTotal": 25000.50,
                        "investmentAccountsTotal": 225000.00,
                        "creditCardAccountsTotal": 5000.00,
                        "accounts": [
                            {
                                "userAccountId": 1001,
                                "name": "Fidelity Brokerage",
                                "firmName": "Fidelity",
                                "accountType": "Investment",
                                "accountTypeGroup": "INVESTMENT",
                                "productType": "INVESTMENT",
                                "currency": "USD",
                                "balance": 225000.00,
                                "isAsset": True,
                                "isCustom": False,
                                "closedDate": "",
                                "advisoryFeePercentage": "NaN",
                                "feesPerYear": "120.50",
                            },
                            {
                                "userAccountId": 1002,
                                "name": "Visa Signature",
                                "firmName": "Chase",
                                "accountType": "Credit Card",
                                "accountTypeGroup": "CREDIT_CARD",
                                "currency": "USD",
                                "balance": 5000.00,
                                "creditLimit": 25000.00,
                                "isAsset": False,
                                "isCustom": True,
                                "isClosed": True,
                            },
                        ],
                    }
                ),
                url=req.url,
            )

        if path == "/account/getAccountTypes2":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "accountTypes": [
                            {"id": "MANUAL_CASH", "name": "Manual Cash", "isAsset": True},
                            {"id": "MANUAL_LOAN", "name": "Manual Loan", "isAsset": False},
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/account/getBillReminders":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "billReminders": [
                            {
                                "userAccountId": 1002,
                                "accountName": "Visa Signature",
                                "dueDate": "2026-12-28",
                                "amountDue": 450.25,
                                "minPayment": 35.00,
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/account/getHistories":
            types_param = str(req.payload.get("types", ""))
            # Empower omits bank/credit card balances unless BOTH balances & networth are requested
            if "balances" in types_param:
                assert types_param == '["balances","networth"]'
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "networthSummary": {
                            "dateRangeChange": "5000.00",
                            "dateRangePercentageChange": "2.08",
                        },
                        "networthHistories": [
                            {
                                "date": "2026-12-18",
                                "networth": 240000.50,
                                "totalAssets": 245000.50,
                                "totalLiabilities": 5000.00,
                                "totalCash": 25000.50,
                                "totalInvestment": 220000.00,
                                "totalCredit": 5000.00,
                            },
                            {
                                "date": "2026-12-19",
                                "networth": 245000.50,
                                "totalAssets": 250000.50,
                                "totalLiabilities": 5000.00,
                                "totalCash": 25000.50,
                                "totalInvestment": 225000.00,
                                "totalCredit": 5000.00,
                            },
                        ],
                        "histories": [
                            {
                                "date": "2026-12-18",
                                "balances": {
                                    "1001": 220000.00,
                                    "1001Annotation": None,
                                    "1002": 5000.00,
                                    "1002Annotation": "STALE",
                                    "aggregateBalance": 215000.00,
                                },
                            },
                            {
                                "date": "2026-12-19",
                                "balances": {
                                    "1001": 225000.00,
                                    "1002": 5000.00,
                                    "aggregateBalance": 220000.00,
                                },
                            },
                        ],
                    }
                ),
                url=req.url,
            )

        if path in ("/invest/getHoldings", "/invest/getClassifiedHoldings"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "holdingsTotalValue": 225000.00,
                        "holdings": [
                            {
                                "userAccountId": 1001,
                                "accountName": "Fidelity Brokerage",
                                "ticker": "VTI",
                                "cusip": "922908769",
                                "description": "Vanguard Total Stock Market ETF",
                                "quantity": "750",
                                "price": "300.00",
                                "value": "225000.00",
                                "costBasis": "180000.00",
                                "oneDayValueChange": "1500.00",
                                "feesPerYear": "NaN",
                                "source": "USER",
                            }
                        ],
                        "classifications": [
                            {
                                "classificationTypeName": "U.S. Stocks",
                                "value": "225000.00",
                                "percent": "100.0",
                            }
                        ],
                    }
                ),
                url=req.url,
            )

        if path == "/invest/searchSecurity":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "securities": [
                            {
                                "ticker": "VTI",
                                "description": "Vanguard Total Stock Market ETF",
                                "cusip": "922908769",
                                "exchange": "NYSEARCA",
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/account/getPerformanceHistories":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "performanceHistory": [
                            {"date": "2026-12-18", "aggregatePerformance": 0.0, "1001": 0.0},
                            {
                                "date": "2026-12-19",
                                "aggregatePerformance": "0.125",
                                "1001": "0.125",
                            },
                        ],
                        "benchmarkPerformanceHistory": [{"date": "2026-12-19", "^INX": "0.110"}],
                        "accountSummaries": [
                            {
                                "userAccountId": 1001,
                                "accountName": "Fidelity Brokerage",
                                "siteName": "Fidelity",
                                "currentBalance": 225000.00,
                                "percentOfTotal": 100.0,
                                "dateRangePerformance": 0.0,
                                "dateRangePerformanceValueChange": 1500.00,
                                "income": 3200.00,
                                "expense": 45.00,
                                "cashFlow": 0.00,
                            }
                        ],
                    }
                ),
                url=req.url,
            )

        if path == "/invest/getQuotes":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "histories": {
                            "YOU": [
                                {"date": "2026-12-18", "percentChange": 0.0, "close": 100.0},
                                {"date": "2026-12-19", "percentChange": "12.5", "close": 112.5},
                            ],
                            "^INX": [
                                {"date": "2026-12-18", "percentChange": 0.0, "close": 6100.0},
                                {"date": "2026-12-19", "percentChange": "11.0", "close": 6771.0},
                            ],
                        },
                        "quotes": [
                            {
                                "ticker": "YOU",
                                "description": "You Index",
                                "last": "112.50",
                                "change": "0.75",
                                "percentChange": "0.67",
                                "date": "2026-12-19",
                            },
                            {
                                "ticker": "^INX",
                                "description": "S&P 500",
                                "last": "6100.00",
                                "change": "25.00",
                                "percentChange": "0.41",
                                "date": "2026-12-19",
                            },
                        ],
                    }
                ),
                url=req.url,
            )

        if path == "/esog/getGrantHistories":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "grants": [
                            {
                                "grantId": "G-1",
                                "userAccountId": 1001,
                                "companyName": "Acme Corp",
                                "ticker": "ACME",
                                "grantType": "RSU",
                                "totalShares": "300",
                                "vestedShares": "100",
                                "exercisePrice": 0.0,
                                "grantPrice": 99.99,
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/transaction/getUserTransactions":
            # Deliberately return unsorted rows to verify deterministic client-side sort!
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "moneyIn": "5000.00",
                        "moneyOut": "125.50",
                        "transactions": [
                            {
                                "userTransactionId": 9001,
                                "userAccountId": 1002,
                                "transactionDate": "2026-12-15",
                                "accountName": "Visa Signature",
                                "description": "Coffee Shop",
                                "categoryId": 14,
                                "categoryName": "Restaurants",
                                "categoryType": "EXPENSE",
                                "amount": "5.50",
                                "isCashOut": True,
                                "status": "posted",
                                "isEditable": True,
                                "includeInCashManager": True,
                                "tags": ["morning", {"name": "work"}],
                            },
                            {
                                "userTransactionId": 9002,
                                "userAccountId": 1001,
                                "transactionDate": "2026-12-18",
                                "accountName": "Fidelity Brokerage",
                                "description": "Payroll Direct Deposit",
                                "categoryId": 2,
                                "categoryName": "Paychecks/Salary",
                                "categoryType": "INCOME",
                                "amount": "5000.00",
                                "isCashIn": True,
                                "status": "pending",
                                "isEditable": False,
                                "includeInCashManager": False,
                            },
                            {
                                "userTransactionId": 9003,
                                "userAccountId": 1002,
                                "transactionDate": "2026-12-16",
                                "accountName": "Visa Signature",
                                "description": "Groceries",
                                "categoryId": 15,
                                "categoryName": "Groceries",
                                "categoryType": "EXPENSE",
                                "amount": "120.00",
                                "isSpending": True,
                                "status": "posted",
                            },
                        ],
                    }
                ),
                url=req.url,
            )

        if path == "/transactioncategory/getCategories":
            # Top-level list-shaped spData matching live Empower response
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    [
                        {
                            "transactionCategoryId": 14,
                            "name": "Restaurants",
                            "type": "EXPENSE",
                            "isCustom": False,
                        },
                        {
                            "transactionCategoryId": 501,
                            "name": "Hobby Gear",
                            "type": "EXPENSE",
                            "isCustom": True,
                        },
                    ]
                ),
                url=req.url,
            )

        if path == "/transactiontag/getTags":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "tags": [
                            {"tagId": 71, "name": "reimbursable"},
                            {"tagId": 72, "name": "vacation"},
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/account/getUserSpending":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "intervals": [
                            {
                                "type": "MONTH",
                                "current": "1450.00",
                                "target": "3000.00",
                                "average": "2800.00",
                                "details": [{"date": "2026-12-19", "amount": "1450.00"}],
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/account/getTargetSaving":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope({"targetSaving": "36000.00", "currentSaving": "30000.00"}),
                url=req.url,
            )

        if path in (
            "/transfer/getTransfers",
            "/transfer/getTransfersV3",
            "/transfer/getRecentTransfers",
        ):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "transfers": [
                            {
                                "transferId": "TR-100",
                                "status": "COMPLETED",
                                "amount": "500.00",
                                "scheduledDate": "2026-12-10",
                                "fromAccountName": "Checking",
                                "toAccountName": "Empower Cash",
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/invest/getMyLifePlans":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "plans": [
                            {
                                "planId": "P-1",
                                "name": "Baseline Retirement",
                                "probabilityOfSuccess": "91",
                                "retirementAge": 60,
                                "retirementSpending": "95000.00",
                                "status": "ACTIVE",
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/invest/getMyLifeGoals":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "goals": [
                            {
                                "goalId": "GOAL-1",
                                "name": "Annual Travel",
                                "type": "SPENDING",
                                "amount": "15000.00",
                                "startYear": 2035,
                                "endYear": 2055,
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/financialplanner/getFinancialPlanner":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "emergencySavingsBalance": "25000.50",
                        "minEmergencySavingsTarget": "18000.00",
                        "maxEmergencySavingsTarget": "36000.00",
                        "totalDebt": "5000.00",
                    }
                ),
                url=req.url,
            )

        if path == "/profile/getUserProfile":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "userGuid": "guid-123",
                        "email": "user@example.test",
                        "firstName": "Alex",
                        "lastName": "Rivera",
                        "phone": "555-0100",
                    }
                ),
                url=req.url,
            )

        if path == "/profile/getBoundDevices":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "devices": [
                            {
                                "deviceId": "DEV-1",
                                "deviceName": "Chrome on Windows",
                                "lastLoginDate": "2026-12-19T10:00:00Z",
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path in ("/person/getPersons", "/person/getPerson"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "persons": [
                            {
                                "personId": "PER-1",
                                "firstName": "Alex",
                                "lastName": "Rivera",
                                "relationship": "SELF",
                                "birthDate": "1988-05-10",
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path in ("/message/getUserMessages", "/message/getInsights"):
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "messages": [
                            {
                                "userMessageId": "MSG-1",
                                "title": "Monthly Cashflow Summary",
                                "summary": "You saved $4,874.50",
                                "createdDate": "2026-12-19T08:00:00Z",
                                "hasViewed": False,
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        if path == "/filecabinet/getEdocuments":
            return HttpResponse(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text=_ok_envelope(
                    {
                        "documents": [
                            {
                                "documentId": "DOC-1",
                                "name": "2026 Statement.pdf",
                                "documentType": "STATEMENT",
                                "createdDate": "2026-12-01T00:00:00Z",
                            }
                        ]
                    }
                ),
                url=req.url,
            )

        return HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=_ok_envelope({"ok": True, "endpoint": path}),
            url=req.url,
        )

    return ReplayTransport(stub_handler=responder)


def test_accounts_and_histories_read_services() -> None:
    with EmpowerClient(_build_full_read_stub()) as client:
        snap = client.accounts.list_accounts()
        assert snap.summary.networth == Decimal("245000.50")
        assert len(snap.accounts) == 2

        inv = client.accounts.get_account_by_id(1001)
        assert inv.category_group == AccountCategoryGroup.INVESTMENT
        assert inv.nature == BalanceNature.ASSET
        assert inv.origin == AccountOrigin.AGGREGATED
        assert inv.lifecycle == AccountLifecycle.OPEN
        assert inv.advisory_fee_percentage is None  # NaN safely coerced to None
        assert inv.fees_per_year == Decimal("120.50")

        card = client.accounts.get_account_by_name("Visa Signature")
        assert card.category_group == AccountCategoryGroup.CREDIT
        assert card.nature == BalanceNature.LIABILITY
        assert card.origin == AccountOrigin.MANUAL
        assert card.lifecycle == AccountLifecycle.CLOSED

        with pytest.raises(AccountNotFoundError):
            client.accounts.get_account_by_id(999999)
        with pytest.raises(AccountNotFoundError):
            client.accounts.get_account_by_name("Nonexistent")

        types = client.accounts.list_account_types()
        assert len(types) == 2
        assert types[0].nature == BalanceNature.ASSET
        assert types[1].nature == BalanceNature.LIABILITY

        reminders = client.accounts.list_bill_reminders()
        assert len(reminders) == 1
        assert reminders[0].amount_due == Decimal("450.25")
        assert reminders[0].due_date == date(2026, 12, 28)

        assert client.accounts.list_accounts_by_site()["ok"] is True
        assert client.accounts.get_contribution_limits()["ok"] is True
        assert client.accounts.get_person_accounts()["ok"] is True
        assert client.accounts.search_sites("Fidelity")["ok"] is True
        assert client.accounts.get_popular_sites()["ok"] is True

        # Histories & annotation-aware balance precision
        nw = client.histories.get_net_worth(date(2026, 12, 18), date(2026, 12, 19))
        assert nw.date_range_change == Decimal("5000.00")
        assert nw.date_range_percentage_change == Decimal("2.08")
        assert len(nw.entries) == 2
        assert nw.entries[-1].networth == Decimal("245000.50")

        bals = client.histories.get_account_balances(
            date(2026, 12, 18),
            date(2026, 12, 19),
            account_ids=[1001, 1002],
        )
        assert bals.latest_aggregate_balance == Decimal("220000.00")
        pts_1001 = [p for p in bals.balances if p.user_account_id == 1001]
        assert pts_1001[0].precision == BalancePrecision.EXACT
        pts_1002 = [p for p in bals.balances if p.user_account_id == 1002]
        assert pts_1002[0].precision == BalancePrecision.APPROXIMATE
        assert pts_1002[0].annotation == "STALE"
        assert pts_1002[1].precision == BalancePrecision.EXACT

        assert (
            client.histories.get_networth_histories_direct(
                date(2026, 12, 18),
                date(2026, 12, 19),
            )["ok"]
            is True
        )

        # Validation guards
        with pytest.raises(EmpowerConfigurationError, match="start_date"):
            client.histories.get_net_worth(date(2026, 12, 20), date(2026, 12, 19))
        with pytest.raises(EmpowerConfigurationError, match="positive integer"):
            client.histories.get_account_balances(
                date(2026, 12, 18),
                date(2026, 12, 19),
                account_ids=[0],
            )


def test_investments_transactions_taxonomy_cashflow_planners_and_profile() -> None:
    with EmpowerClient(_build_full_read_stub()) as client:
        # Investments
        holdings = client.investments.list_holdings(
            account_ids=[1001],
            consolidation=ConsolidationMode.CONSOLIDATED,
        )
        assert holdings.total_value == Decimal("225000.00")
        assert holdings.holdings[0].ticker == "VTI"
        assert holdings.holdings[0].source == "USER"
        assert holdings.holdings[0].fees_per_year is None
        assert holdings.classifications[0].asset_class == "U.S. Stocks"

        classified = client.investments.list_classified_holdings()
        assert len(classified.holdings) == 1
        matches = client.investments.search_securities("VTI")
        assert matches[0].cusip == "922908769"

        perf = client.investments.get_performance(
            date(2026, 12, 1),
            date(2026, 12, 19),
            account_ids=[1001],
        )
        assert perf.investments[0].cumulative_percent == Decimal("0")
        assert perf.investments[-1].cumulative_percent == Decimal("0.125")
        assert perf.benchmarks[0].cumulative_percent == Decimal("0.110")
        assert perf.account_summaries[0].percent_change == Decimal("0")
        assert perf.account_summaries[0].value_change == Decimal("1500.00")
        assert perf.account_summaries[0].income == Decimal("3200")

        quotes = client.investments.get_quotes(date(2026, 12, 1), date(2026, 12, 19))
        # Day-0 0.0 percentChange must NOT fall back to 6100.0 close!
        assert quotes.portfolio_vs_benchmark[0].portfolio_percent == Decimal("0")
        assert quotes.portfolio_vs_benchmark[0].benchmark_percent == Decimal("0")
        assert quotes.portfolio_vs_benchmark[-1].portfolio_percent == Decimal("12.5")
        assert quotes.you_last == Decimal("112.50")
        assert quotes.market_quotes[0].last_price == Decimal("6100.00")

        grants = client.investments.list_equity_grants()
        assert grants[0].grant_id == "G-1"
        assert grants[0].vested_shares == Decimal("100")
        assert grants[0].exercise_price == Decimal("0")

        assert client.investments.list_holdings_by_type()["ok"] is True
        assert client.investments.get_asset_classification("vti")["ok"] is True
        assert client.investments.get_market_movers()["ok"] is True
        assert client.investments.get_gains()["ok"] is True
        assert client.investments.get_investment_checkup()["ok"] is True
        assert client.investments.get_401k_fund_fees()["ok"] is True
        assert client.investments.get_fee_projection()["ok"] is True
        assert client.investments.list_grant_companies()["ok"] is True

        # Transactions (deterministic descending & ascending client-side sort!)
        tx_desc = client.transactions.list_transactions(
            date(2026, 12, 1),
            date(2026, 12, 19),
            sort_order=SortOrder.DESCENDING,
        )
        assert [t.user_transaction_id for t in tx_desc.transactions] == [9002, 9003, 9001]
        assert tx_desc.summary.net_cashflow == Decimal("4874.50")
        assert tx_desc.transactions[0].direction == CashflowDirection.INFLOW
        assert tx_desc.transactions[0].status == TransactionStatus.PENDING
        assert tx_desc.transactions[0].editability == EditabilityState.LOCKED
        assert tx_desc.transactions[0].cash_manager_inclusion == CashManagerInclusion.EXCLUDED
        assert tx_desc.transactions[-1].tags == ("morning", "work")
        assert tx_desc.transactions[-1].editability == EditabilityState.EDITABLE

        tx_asc = client.transactions.list_transactions(
            date(2026, 12, 1),
            date(2026, 12, 19),
            sort_order=SortOrder.ASCENDING,
        )
        assert [t.user_transaction_id for t in tx_asc.transactions] == [9001, 9003, 9002]
        assert (
            client.transactions.list_top_cashflow_transactions(
                date(2026, 12, 1),
                date(2026, 12, 19),
            )["ok"]
            is True
        )
        assert client.transactions.list_transaction_types()["ok"] is True

        with pytest.raises(EmpowerConfigurationError, match="page"):
            client.transactions.list_transactions(date(2026, 12, 1), date(2026, 12, 2), page=-1)
        with pytest.raises(EmpowerConfigurationError, match="rows_per_page"):
            client.transactions.list_transactions(
                date(2026, 12, 1),
                date(2026, 12, 2),
                rows_per_page=0,
            )

        # Taxonomy (Categories & Tags)
        cats = client.categories.list_categories()
        assert len(cats) == 2
        hobby = client.categories.get_category_by_name("hobby gear")
        assert hobby.category_id == 501
        assert hobby.kind == CategoryKind.EXPENSE
        assert hobby.origin == AccountOrigin.MANUAL
        assert client.categories.get_category_by_id(14).name == "Restaurants"
        with pytest.raises(CategoryNotFoundError):
            client.categories.get_category_by_id(9999)

        tags = client.tags.list_tags()
        assert len(tags) == 2
        assert client.tags.get_tag_by_name("VACATION").tag_id == 72
        assert client.tags.get_tag_by_id(71).name == "reimbursable"
        with pytest.raises(TagNotFoundError):
            client.tags.get_tag_by_name("missing-tag")

        # Cashflow & Read-only Transfers (while real-money transfer submit remains FORBIDDEN!)
        spending = client.cashflow.get_user_spending(
            date(2026, 12, 1),
            date(2026, 12, 19),
            intervals=(SpendingInterval.MONTH,),
        )
        assert spending[0].interval == SpendingInterval.MONTH
        assert spending[0].current_amount == Decimal("1450.00")
        savings = client.cashflow.get_savings_target()
        assert savings.target_amount == Decimal("36000.00")
        assert len(client.cashflow.list_transfers()) == 1
        assert len(client.cashflow.list_transfers_v3()) == 1
        assert len(client.cashflow.list_recent_transfers()) == 1
        assert client.cashflow.get_transfer_instructions()["ok"] is True
        assert client.cashflow.get_annual_cashflow(year=2026)["ok"] is True
        assert client.cashflow.get_annual_cashflow_what_if()["ok"] is True
        assert client.cashflow.get_retirement_cashflow()["ok"] is True

        with pytest.raises(MutationBlockedError):
            client.raw_call("/transfer/submitTransfer", {"amount": "100.00"})

        # Planners
        plans = client.planners.list_retirement_plans()
        assert plans[0].plan_id == "P-1"
        assert plans[0].success_probability == Decimal("91")
        goals = client.planners.list_retirement_goals()
        assert goals[0].amount == Decimal("15000.00")
        fp = client.planners.get_financial_planner()
        assert fp.emergency_fund_balance == Decimal("25000.50")
        assert client.planners.get_retirement_overview()["ok"] is True
        assert client.planners.get_retirement_inputs()["ok"] is True
        assert client.planners.get_retirement_plan("P-1")["ok"] is True
        assert client.planners.get_retirement_income()["ok"] is True
        assert client.planners.get_retirement_plan_check()["ok"] is True
        assert client.planners.get_emergency_savings_history()["ok"] is True
        assert client.planners.get_debt_payment_history()["ok"] is True
        assert client.planners.get_cashflow_planner_input()["ok"] is True
        assert client.planners.run_cashflow_planner()["ok"] is True
        assert client.planners.get_college_planner_input()["ok"] is True
        assert client.planners.search_colleges("UW")["ok"] is True
        assert client.planners.get_state_average_tuitions()["ok"] is True
        assert client.planners.get_risk_tolerance_input()["ok"] is True
        assert client.planners.run_risk_tolerance()["ok"] is True

        # Profile, Persons, Messages, Documents
        prof = client.profile.get_user_profile()
        assert prof.first_name == "Alex"
        devices = client.profile.list_bound_devices()
        assert devices[0].device_id == "DEV-1"
        persons = client.profile.list_persons()
        assert persons[0].birth_date == date(1988, 5, 10)
        assert len(client.profile.get_person("PER-1")) == 1
        msgs = client.profile.list_messages()
        assert msgs[0].read_status == MessageReadStatus.UNREAD
        assert len(client.profile.list_insights()) == 1
        docs = client.profile.list_edocuments()
        assert docs[0].name == "2026 Statement.pdf"
        assert client.profile.get_user_preferences()["ok"] is True
        assert client.profile.get_ui_preferences()["ok"] is True
        assert client.profile.get_advisor_info()["ok"] is True
        assert client.profile.get_completeness_meter()["ok"] is True
        assert client.profile.list_milestones()["ok"] is True
        assert client.profile.list_planning_topics()["ok"] is True


def test_empower_client_factories_and_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(EmpowerConfigurationError, match="Untrusted Empower base_url"):
        EmpowerClient(_build_full_read_stub(), base_url="https://untrusted.example.com")

    # Offline REPLAY_ONLY factory without constructing live CurlCffiTransport
    with EmpowerClient(cassette_mode=CassetteMode.REPLAY_ONLY) as offline_client:
        assert offline_client.rpc.transport.kind.value == "replay"

    # from_cached_session raises SessionExpiredError when session file is absent
    missing_sess = tmp_path / "missing_session.json"
    with pytest.raises(SessionExpiredError):
        EmpowerClient.from_cached_session(
            session_path=missing_sess,
            circuit_state_path=tmp_path / "circuit.json",
        )

    # Seed valid session and construct via from_cached_session & from_curl
    seeded_sess = tmp_path / "seeded_session.json"
    SessionStore(seeded_sess).save(
        SessionState(
            csrf="cached-csrf-1",
            cookies=(
                CookieRecord(name="JSESSIONID", value="js-1", domain=".empower-retirement.com"),
            ),
            base_url="https://pc-api.empower-retirement.com",
        )
    )
    with EmpowerClient.from_cached_session(
        session_path=seeded_sess,
        circuit_state_path=tmp_path / "circuit.json",
    ) as cached_client:
        assert cached_client.rpc.csrf == "cached-csrf-1"

    curl_sess = tmp_path / "curl_session.json"
    with EmpowerClient.from_curl(
        "curl 'https://home.personalcapital.com/api/newaccount/getAccounts2' "
        "-H 'Cookie: JSESSIONID=pc-1' -d 'csrf=pc-csrf-1'",
        session_path=curl_sess,
        circuit_state_path=tmp_path / "circuit2.json",
    ) as curl_client:
        assert curl_client.rpc.base_url == "https://home.personalcapital.com"
        assert curl_client.rpc.csrf == "pc-csrf-1"

    # Conflicting ReplayTransport + cassette_mode raises EmpowerConfigurationError
    with pytest.raises(EmpowerConfigurationError, match="ReplayTransport"):
        EmpowerClient(
            _build_full_read_stub(),
            cassette_mode=CassetteMode.REPLAY_ONLY,
        )

    # Parser edge cases: numeric epoch closedDate, 0 sentinel, compact ISO, pre-1970, big digit str
    from personal_capital.circuit_breaker import CircuitBreaker
    from personal_capital.enums import PacingProfile
    from personal_capital.models import (
        parse_account,
        parse_financial_planner_overview,
        parse_quotes_snapshot,
        parse_spending_summaries,
        parse_transfers,
        parse_user_messages,
        to_optional_date,
        to_optional_datetime,
    )
    from personal_capital.pacing import PacingController

    closed_acct = parse_account({"userAccountId": 5, "closedDate": 1734566400000})
    assert closed_acct.lifecycle == AccountLifecycle.CLOSED
    assert closed_acct.closed_date == date(2024, 12, 19)

    # Zero epoch sentinels (0, "0") must stay None -> AccountLifecycle.OPEN
    open_zero_int = parse_account({"userAccountId": 6, "accountId": "   ", "closedDate": 0})
    assert open_zero_int.lifecycle == AccountLifecycle.OPEN
    assert open_zero_int.closed_date is None
    assert open_zero_int.account_id == "6"

    open_zero_str = parse_account({"closedDate": "0", "accountType": "   ", "accountTypeNew": "CD"})
    assert open_zero_str.lifecycle == AccountLifecycle.OPEN
    assert open_zero_str.account_id == ""
    assert open_zero_str.account_type == "CD"

    assert to_optional_date(0) is None
    assert to_optional_date("0") is None
    assert to_optional_date("20261219") == date(2026, 12, 19)
    assert to_optional_datetime("20261219") == datetime(2026, 12, 19, tzinfo=UTC)
    assert to_optional_date("2026-12-19T22:00:00-08:00") == date(2026, 12, 20)
    assert to_optional_date("2026-12-19GARBAGE") is None
    assert to_optional_date("9" * 5000) is None
    assert to_optional_datetime("9" * 5000) is None
    assert to_optional_date("-63158400000") == date(1968, 1, 1)
    assert to_optional_date("²") is None
    assert to_optional_date(10**400) is None
    aware = to_optional_datetime("2026-12-19T10:00:00-08:00")
    assert aware is not None and aware.tzinfo == UTC and aware.hour == 18

    # Empty primary array falls back to populated secondary key via first_dict_list
    msgs = parse_user_messages(
        {
            "messages": [],
            "insights": [
                {"messageId": 42, "title": "   ", "subject": "Fallback Title"},
                {"title": "NoID"},
            ],
        }
    )
    assert len(msgs) == 2
    assert msgs[0].message_id == "42"
    assert msgs[0].title == "Fallback Title"
    assert msgs[1].message_id == ""

    # List-shaped getQuotes histories branch + latestPortfolioQuotes fallback when quotes=[]
    list_quotes = parse_quotes_snapshot(
        {
            "histories": [
                {"date": "2026-12-18", "YOU": 0.0, "^INX": 0.0},
                {"date": "2026-12-19", "you": "3.25", "benchmark": "2.75"},
            ],
            "quotes": [],
            "latestPortfolioQuotes": [
                {
                    "ticker": "^INX",
                    "longName": "   ",
                    "description": "S&P 500",
                    "last": "6100.00",
                    "change": "10.00",
                    "percentChange": "0.16",
                }
            ],
        }
    )
    assert len(list_quotes.portfolio_vs_benchmark) == 2
    assert list_quotes.portfolio_vs_benchmark[0].portfolio_percent == Decimal("0")
    assert list_quotes.portfolio_vs_benchmark[1].portfolio_percent == Decimal("3.25")
    assert list_quotes.market_quotes[0].description == "S&P 500"

    # Numeric transferId and single-interval spending keyed by "type"
    xfers = parse_transfers(
        {
            "transfers": [],
            "recentTransfers": [
                {
                    "transferId": 10042,
                    "amount": "250.00",
                    "scheduledDate": "   ",
                    "date": "2026-12-19",
                    "fromAccountName": "   ",
                    "sourceAccount": "Checking",
                }
            ],
        }
    )
    assert xfers[0].transfer_id == "10042"
    assert xfers[0].scheduled_date == date(2026, 12, 19)
    assert xfers[0].from_account_name == "Checking"

    single_spend = parse_spending_summaries({"type": "WEEK", "current": "120.00"})
    assert len(single_spend) == 1
    assert single_spend[0].interval == SpendingInterval.WEEK

    debt_free = parse_financial_planner_overview({"totalDebt": 0, "emergencySavingsBalance": 0.0})
    assert debt_free.total_debt_balance == Decimal("0")
    assert debt_free.emergency_fund_balance == Decimal("0")

    with EmpowerClient(_build_full_read_stub()) as guard_client:
        with pytest.raises(EmpowerConfigurationError, match=r"datetime\.date"):
            guard_client.histories.get_net_worth(
                datetime(2026, 12, 1, tzinfo=UTC),  # type: ignore[arg-type]
                date(2026, 12, 19),
            )
        with pytest.raises(EmpowerConfigurationError, match="at least one account ID"):
            guard_client.investments.get_performance(
                date(2026, 12, 1),
                date(2026, 12, 19),
                account_ids=[],
            )
        with pytest.raises(EmpowerConfigurationError, match="page"):
            guard_client.transactions.list_transactions(
                date(2026, 12, 1),
                date(2026, 12, 19),
                page=1.5,  # type: ignore[arg-type]
            )
        with pytest.raises(EmpowerConfigurationError, match="rows_per_page"):
            guard_client.transactions.list_transactions(
                date(2026, 12, 1),
                date(2026, 12, 19),
                rows_per_page=10.5,  # type: ignore[arg-type]
            )
        with pytest.raises(EmpowerConfigurationError, match="year"):
            guard_client.cashflow.get_annual_cashflow(year=True)  # type: ignore[arg-type]
        with pytest.raises(EmpowerConfigurationError, match="year"):
            guard_client.cashflow.get_annual_cashflow(year=0)

    # Explicit circuit_state_path=None opts out of disk persistence even when tripped
    default_cb_probe = tmp_path / "default_circuit_probe.json"
    default_sess_probe = tmp_path / "default_session_probe.json"
    monkeypatch.setattr("personal_capital.client.DEFAULT_CIRCUIT_PATH", default_cb_probe)
    monkeypatch.setattr("personal_capital.session.DEFAULT_SESSION_PATH", default_sess_probe)
    from personal_capital.enums import CircuitTripReason, SessionPersistence
    from personal_capital.models import parse_tags

    with EmpowerClient.from_cached_session(
        session_path=seeded_sess,
        circuit_state_path=None,
    ) as mem_cb_client:
        mem_cb_client.rpc.circuit_breaker.trip(
            reason=CircuitTripReason.HTTP_FORBIDDEN,
            endpoint="/newaccount/getAccounts2",
            cooldown_seconds=60.0,
        )
    assert not default_cb_probe.exists()

    # Injected/replay transport defaults to SessionPersistence.MEMORY (no disk write)
    with EmpowerClient(_build_full_read_stub()) as injected_client:
        assert injected_client.auth.session_store.persistence == SessionPersistence.MEMORY
        injected_client.auth.keepalive()
    assert not default_sess_probe.exists()

    for isolated_mode in (CassetteMode.REPLAY_ONLY, CassetteMode.RECORD_ONCE):
        with EmpowerClient.from_cached_session(
            session_path=seeded_sess,
            circuit_state_path=None,
            cassette_mode=isolated_mode,
            cassette_dir=tmp_path / f"cassettes-{isolated_mode.value}",
        ) as isolated_client:
            assert isolated_client.auth.session_store.persistence == SessionPersistence.MEMORY
            assert isolated_client.rpc.csrf == "cached-csrf-1"
            restored_mem = isolated_client.restore_session()
            assert restored_mem is not None and restored_mem.csrf == "cached-csrf-1"
            isolated_client.rpc.set_csrf("synthetic-redacted-token")
            isolated_client.auth.persist_current_session()
            updated_mem = isolated_client.auth.session_store.load()
            assert updated_mem is not None and updated_mem.csrf == "synthetic-redacted-token"
        disk_after = SessionStore(seeded_sess).load()
        assert disk_after is not None and disk_after.csrf == "cached-csrf-1"
    assert not default_sess_probe.exists()

    with EmpowerClient(
        cassette_mode=CassetteMode.RECORD_ONCE,
        cassette_dir=tmp_path / "cassettes-direct-rec",
        circuit_state_path=None,
    ) as direct_rec_client:
        assert direct_rec_client.auth.session_store.persistence == SessionPersistence.MEMORY

    # List-shaped tags spData (including live "tagName"), live nested realName/contacts profile,
    # spHeader.userGuid fallback, and lowercase "you" in dict-shaped quotes histories
    assert parse_tags([{"tagId": 99, "name": "list-tag"}])[0].tag_id == 99
    live_tags = parse_tags([{"tagId": 401, "tagName": "live-wire-tag"}])
    assert live_tags[0].tag_id == 401 and live_tags[0].name == "live-wire-tag"

    from personal_capital.models import parse_bound_devices, parse_user_profile

    live_prof = parse_user_profile(
        {
            "username": "legacy-login-id",
            "realName": {"firstName": "Alex", "lastName": "Rivera", "middleName": "J"},
            "contacts": [
                {"id": 1, "type": "PHONE", "primary": False, "value": "(555) 010-0100"},
                {"id": 2, "type": "EMAIL", "primary": True, "value": "user@example.test"},
            ],
        },
        header_user_guid="guid-from-spheader",
    )
    assert live_prof.user_guid == "guid-from-spheader"
    assert live_prof.first_name == "Alex"
    assert live_prof.last_name == "Rivera"
    assert live_prof.phone == "(555) 010-0100"
    assert live_prof.email == "user@example.test"

    # ProfileService.get_user_profile reads spHeader.userGuid end-to-end
    hdr_prof_tr = ReplayTransport(
        stub_handler=lambda req: HttpResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            text=json.dumps(
                {
                    "spHeader": {"success": True, "userGuid": "hdr-guid-99"},
                    "spData": {"realName": {"firstName": "Sam"}},
                }
            ),
            url=req.url,
        )
    )
    with EmpowerClient(hdr_prof_tr) as hdr_prof_client:
        svc_prof = hdr_prof_client.profile.get_user_profile()
        assert svc_prof.user_guid == "hdr-guid-99"
        assert svc_prof.first_name == "Sam"

    live_devs = parse_bound_devices(
        {
            "devices": [
                {
                    "deviceId": "d-9",
                    "deviceName": "Laptop",
                    "lastLoginDate": 0,
                    "lastLogin": 1734566400000,
                }
            ]
        }
    )
    assert live_devs[0].last_used_at == datetime(2024, 12, 19, tzinfo=UTC)
    lc_quotes = parse_quotes_snapshot(
        {"histories": {"you": [{"date": "2026-12-19", "percentChange": "2.5"}]}}
    )
    assert lc_quotes.portfolio_vs_benchmark[0].portfolio_percent == Decimal("2.5")

    # Mutually exclusive EmpowerClient constructor args raise EmpowerConfigurationError
    with pytest.raises(EmpowerConfigurationError, match="pacing"):
        EmpowerClient(
            _build_full_read_stub(),
            pacing=PacingController(PacingProfile.STEALTH),
            pacing_profile=PacingProfile.STEALTH,
        )
    with pytest.raises(EmpowerConfigurationError, match="circuit_breaker"):
        EmpowerClient(
            _build_full_read_stub(),
            circuit_breaker=CircuitBreaker(),
            circuit_state_path=None,
        )
    with pytest.raises(EmpowerConfigurationError, match="session_store"):
        EmpowerClient(
            _build_full_read_stub(),
            session_store=SessionStore(seeded_sess),
            session_path=seeded_sess,
        )

    # from_curl with invalid PacingProfile.OFF must NOT overwrite existing curl_sess file
    with pytest.raises(EmpowerConfigurationError):
        EmpowerClient.from_curl(
            "curl 'https://pc-api.empower-retirement.com/api/newaccount/getAccounts2' "
            "-H 'Cookie: JSESSIONID=bad' -d 'csrf=should-not-save'",
            session_path=curl_sess,
            pacing_profile=PacingProfile.OFF,
        )
    preserved = SessionStore(curl_sess).load()
    assert preserved is not None and preserved.csrf == "pc-csrf-1"
