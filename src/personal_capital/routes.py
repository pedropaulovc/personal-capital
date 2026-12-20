"""Static catalog of Empower Personal Dashboard RPC endpoints and their structural safety tiers."""

from __future__ import annotations

import re
from dataclasses import dataclass

from personal_capital.enums import EndpointSafety, UnknownRoutePolicy
from personal_capital.exceptions import EmpowerConfigurationError

_VALID_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def normalize_rpc_path(path: str) -> str:
    """Canonicalize an Empower RPC path to '/<service>/<action>' via strict segment allowlist."""
    stripped = path.strip()
    if not stripped or any(ch.isspace() for ch in stripped):
        raise EmpowerConfigurationError(
            f"Invalid RPC path {path!r}: empty paths and internal whitespace are forbidden."
        )

    raw_segments = [seg for seg in stripped.split("/") if seg]
    for seg in raw_segments:
        if seg in (".", "..") or not _VALID_SEGMENT_RE.match(seg):
            raise EmpowerConfigurationError(
                f"Invalid RPC path {path!r}: segment {seg!r} contains forbidden characters."
            )

    if raw_segments and raw_segments[0].lower() == "api":
        raw_segments = raw_segments[1:]

    if not raw_segments:
        raise EmpowerConfigurationError(
            f"Invalid RPC path {path!r}: at least one service/action segment is required."
        )
    return "/" + "/".join(raw_segments)


@dataclass(frozen=True, slots=True)
class RouteSpec:
    """Metadata and structural safety classification for one Empower RPC endpoint."""

    path: str
    domain: str
    action: str
    safety: EndpointSafety


def _r(path: str, domain: str, action: str, safety: EndpointSafety) -> RouteSpec:
    return RouteSpec(
        path=normalize_rpc_path(path),
        domain=domain,
        action=action,
        safety=safety,
    )


_ROUTE_LIST: tuple[RouteSpec, ...] = (
    # --- Authentication & Session Lifecycle ---
    _r(
        "/auth/multiauth/noauth/authenticate",
        "auth",
        "multiauth_authenticate",
        EndpointSafety.AUTH_FLOW,
    ),
    _r("/login/identifyUser", "auth", "identify_user", EndpointSafety.AUTH_FLOW),
    _r("/login/querySession", "auth", "query_session", EndpointSafety.READ),
    _r("/login/keepalive", "auth", "keep_alive", EndpointSafety.READ),
    _r("/login/switchUser", "auth", "switch_user", EndpointSafety.AUTH_FLOW),
    _r("/credential/authenticateToken", "auth", "authenticate_token", EndpointSafety.AUTH_FLOW),
    _r(
        "/credential/authenticatePassword",
        "auth",
        "authenticate_password",
        EndpointSafety.AUTH_FLOW,
    ),
    _r("/credential/challengeSms", "auth", "challenge_sms", EndpointSafety.AUTH_FLOW),
    _r("/credential/authenticateSms", "auth", "authenticate_sms", EndpointSafety.AUTH_FLOW),
    _r(
        "/credential/challengeSmsFreemium",
        "auth",
        "challenge_sms_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r(
        "/credential/authenticateSmsFreemium",
        "auth",
        "authenticate_sms_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r("/credential/challengeEmail", "auth", "challenge_email", EndpointSafety.AUTH_FLOW),
    _r(
        "/credential/authenticateEmailByCode",
        "auth",
        "authenticate_email_by_code",
        EndpointSafety.AUTH_FLOW,
    ),
    _r("/credential/authenticateSsn", "auth", "authenticate_ssn", EndpointSafety.AUTH_FLOW),
    _r("/credential/enrollTotp", "auth", "enroll_totp", EndpointSafety.DASHBOARD_MUTATION),
    _r("/credential/getTotpRecoveryCodes", "auth", "get_totp_recovery_codes", EndpointSafety.READ),
    _r(
        "/credential/challengeEmailFreemium",
        "auth",
        "challenge_email_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r(
        "/credential/authenticateEmailByCodeFreemium",
        "auth",
        "authenticate_email_by_code_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r(
        "/credential/challengePhoneFreemium",
        "auth",
        "challenge_phone_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r(
        "/credential/authenticatePhoneFreemium",
        "auth",
        "authenticate_phone_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r(
        "/credential/rememberDeviceFreemium",
        "auth",
        "remember_device_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r(
        "/credential/challengeResetPasswordFreemium",
        "auth",
        "challenge_reset_password_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r(
        "/credential/authenticateResetPasswordTokenFreemium",
        "auth",
        "authenticate_reset_password_token_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r(
        "/credential/resetPasswordFreemium",
        "auth",
        "reset_password_freemium",
        EndpointSafety.AUTH_FLOW,
    ),
    _r("/totp/recovery-code", "auth", "totp_recovery_code", EndpointSafety.AUTH_FLOW),
    _r("/totp/setup", "auth", "totp_setup", EndpointSafety.AUTH_FLOW),
    _r("/totp/setup/init", "auth", "totp_setup_init", EndpointSafety.AUTH_FLOW),
    _r("/totp/setup/complete", "auth", "totp_setup_complete", EndpointSafety.AUTH_FLOW),
    # --- Accounts (Linked & Manual) ---
    _r("/newaccount/getAccounts", "accounts", "get_accounts_v1", EndpointSafety.READ),
    _r("/newaccount/getAccounts2", "accounts", "get_accounts", EndpointSafety.READ),
    _r("/newaccount/getAccountsBySite", "accounts", "get_accounts_by_site", EndpointSafety.READ),
    _r("/newaccount/getProductAccounts", "accounts", "get_product_accounts", EndpointSafety.READ),
    _r(
        "/newaccount/getAssociatedAccounts",
        "accounts",
        "get_associated_accounts",
        EndpointSafety.READ,
    ),
    _r(
        "/newaccount/getStandingFundingInstructions",
        "accounts",
        "get_standing_funding_instructions",
        EndpointSafety.READ,
    ),
    _r("/newaccount/getPersonAccounts", "accounts", "get_person_accounts", EndpointSafety.READ),
    _r("/account/getAccountTypes", "accounts", "get_account_types_v1", EndpointSafety.READ),
    _r("/account/getAccountTypes2", "accounts", "get_account_types", EndpointSafety.READ),
    _r(
        "/account/getAccountContributionLimits",
        "accounts",
        "get_contribution_limits",
        EndpointSafety.READ,
    ),
    _r("/account/getBillReminders", "accounts", "get_bill_reminders", EndpointSafety.READ),
    _r(
        "/newaccount/refreshAccounts",
        "accounts",
        "refresh_accounts",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/refreshAccountsWithExtendedDetails",
        "accounts",
        "refresh_accounts_extended",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/createAccounts2",
        "accounts",
        "create_manual_account",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/createAccounts",
        "accounts",
        "create_accounts_v1",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/createAggregatedAccount",
        "accounts",
        "create_aggregated_account",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/updateAccount",
        "accounts",
        "update_manual_account",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/updateAggregatedAccount",
        "accounts",
        "update_aggregated_account",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/updateAccountOverrides",
        "accounts",
        "update_account_overrides",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/updateCredentials",
        "accounts",
        "update_site_credentials",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/account/updateAccountInfo",
        "accounts",
        "update_account_info",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/account/updateBillReminder",
        "accounts",
        "update_bill_reminder",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/newaccount/closeAccount", "accounts", "close_account", EndpointSafety.DASHBOARD_MUTATION),
    _r(
        "/newaccount/reopenAccount", "accounts", "reopen_account", EndpointSafety.DASHBOARD_MUTATION
    ),
    _r(
        "/newaccount/removeManualAccounts",
        "accounts",
        "remove_manual_accounts",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/removeDisabledAccount",
        "accounts",
        "remove_disabled_account",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/removeAccounts",
        "accounts",
        "remove_accounts",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/savePersonAccounts",
        "accounts",
        "save_person_accounts",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/assignAccountsToPersons",
        "accounts",
        "assign_accounts_to_persons",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/unassignAccountsFromPersons",
        "accounts",
        "unassign_accounts_from_persons",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/site/getSite", "accounts", "get_site", EndpointSafety.READ),
    _r(
        "/site/getOnUs401KSiteCredential",
        "accounts",
        "get_on_us_401k_site_credential",
        EndpointSafety.READ,
    ),
    _r("/search/searchSites", "accounts", "search_sites", EndpointSafety.READ),
    _r("/search/getPopularSites", "accounts", "get_popular_sites", EndpointSafety.READ),
    _r(
        "/search/getPopularSitesAndProducts",
        "accounts",
        "get_popular_sites_and_products",
        EndpointSafety.READ,
    ),
    _r(
        "/search/getPopular401Kproducts",
        "accounts",
        "get_popular_401k_products",
        EndpointSafety.READ,
    ),
    _r("/search/getCustomProducts", "accounts", "get_custom_products", EndpointSafety.READ),
    _r(
        "/fastlink/getAuthenticationDetails",
        "accounts",
        "get_fastlink_auth_details",
        EndpointSafety.READ,
    ),
    _r(
        "/fastlink/linkAccount",
        "accounts",
        "fastlink_link_account",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/newaccount/getAccountsLite", "accounts", "get_accounts_lite", EndpointSafety.READ),
    _r("/newaccount/getAccountTitle", "accounts", "get_account_title", EndpointSafety.READ),
    _r(
        "/newaccount/createUnifiedManualAccounts",
        "accounts",
        "create_unified_manual_accounts",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/startStatementDownload",
        "accounts",
        "start_statement_download",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/newaccount/removeStatement",
        "accounts",
        "remove_statement",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/plaid/getAuthenticationDetails",
        "accounts",
        "get_plaid_auth_details",
        EndpointSafety.READ,
    ),
    _r("/plaid/linkAccount", "accounts", "plaid_link_account", EndpointSafety.DASHBOARD_MUTATION),
    _r("/plaid/events", "accounts", "plaid_events", EndpointSafety.DASHBOARD_MUTATION),
    # --- Balance, Net Worth & Performance Histories ---
    _r("/account/getHistories", "histories", "get_histories", EndpointSafety.READ),
    _r(
        "/account/getHistoriesForOneYear",
        "histories",
        "get_histories_one_year",
        EndpointSafety.READ,
    ),
    _r("/account/getNetworthHistories", "histories", "get_networth_histories", EndpointSafety.READ),
    _r(
        "/account/getSponsorPlanHistories",
        "histories",
        "get_sponsor_plan_histories",
        EndpointSafety.READ,
    ),
    _r(
        "/account/getPerformanceHistories",
        "histories",
        "get_performance_histories",
        EndpointSafety.READ,
    ),
    _r(
        "/account/getPerformanceHistoriesForOneYear",
        "histories",
        "get_performance_histories_one_year",
        EndpointSafety.READ,
    ),
    # --- Investments, Holdings, Classifications & Grants ---
    _r("/invest/getHoldings", "investments", "get_holdings", EndpointSafety.READ),
    _r("/invest/getHoldingsByType", "investments", "get_holdings_by_type", EndpointSafety.READ),
    _r(
        "/invest/getClassifiedHoldings",
        "investments",
        "get_classified_holdings",
        EndpointSafety.READ,
    ),
    _r(
        "/invest/getAssetClassification",
        "investments",
        "get_asset_classification",
        EndpointSafety.READ,
    ),
    _r("/invest/searchSecurity", "investments", "search_security", EndpointSafety.READ),
    _r("/invest/getQuotes", "investments", "get_quotes", EndpointSafety.READ),
    _r("/invest/getQuotesForOneYear", "investments", "get_quotes_one_year", EndpointSafety.READ),
    _r("/invest/getMarketMovers", "investments", "get_market_movers", EndpointSafety.READ),
    _r("/invest/getGains", "investments", "get_gains", EndpointSafety.READ),
    _r("/invest/getCryptoCoins", "investments", "get_crypto_coins", EndpointSafety.READ),
    _r(
        "/invest/getInvestmentCheckup",
        "investments",
        "get_investment_checkup_v1",
        EndpointSafety.READ,
    ),
    _r(
        "/invest/getInvestmentCheckup2",
        "investments",
        "get_investment_checkup",
        EndpointSafety.READ,
    ),
    _r(
        "/invest/getInvestmentCheckup3",
        "investments",
        "get_investment_checkup_v3",
        EndpointSafety.READ,
    ),
    _r(
        "/invest/getMAInvestmentCheckup",
        "investments",
        "get_ma_investment_checkup",
        EndpointSafety.READ,
    ),
    _r("/invest/getAllStrategies", "investments", "get_all_strategies", EndpointSafety.READ),
    _r("/invest/getTaxBenefit", "investments", "get_tax_benefit", EndpointSafety.READ),
    _r("/invest/getRecommendation", "investments", "get_recommendation", EndpointSafety.READ),
    _r("/invest/getMyStrategy", "investments", "get_my_strategy", EndpointSafety.READ),
    _r(
        "/invest/getStrategyProjection",
        "investments",
        "get_strategy_projection",
        EndpointSafety.READ,
    ),
    _r(
        "/invest/marketCommentaryContent",
        "investments",
        "get_market_commentary",
        EndpointSafety.READ,
    ),
    _r("/invest/getTaxSavings", "investments", "get_tax_savings", EndpointSafety.READ),
    _r("/fundfee/get401kFundFees", "investments", "get_401k_fund_fees", EndpointSafety.READ),
    _r(
        "/fundfee/getFeeProjectionData",
        "investments",
        "get_fee_projection_data",
        EndpointSafety.READ,
    ),
    _r(
        "/account/addHolding",
        "investments",
        "add_manual_holding",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/account/updateHolding",
        "investments",
        "update_manual_holding",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/account/removeHolding",
        "investments",
        "remove_manual_holding",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/invest/updateSecurityInfo",
        "investments",
        "update_security_info",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/invest/updateAssetClassification",
        "investments",
        "update_asset_classification",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/invest/updateInvestmentCheckup",
        "investments",
        "update_investment_checkup",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/invest/submitInvestmentCheckupAction",
        "investments",
        "submit_investment_checkup_action",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/esog/getGrantHistories", "investments", "get_grant_histories", EndpointSafety.READ),
    _r("/esog/getCompanies", "investments", "get_grant_companies", EndpointSafety.READ),
    _r("/esog/addGrant", "investments", "add_grant", EndpointSafety.DASHBOARD_MUTATION),
    _r("/esog/updateGrant", "investments", "update_grant", EndpointSafety.DASHBOARD_MUTATION),
    _r("/esog/removeGrant", "investments", "remove_grant", EndpointSafety.DASHBOARD_MUTATION),
    # --- Transactions, Categories & Tags ---
    _r(
        "/transaction/getUserTransactions",
        "transactions",
        "get_user_transactions",
        EndpointSafety.READ,
    ),
    _r(
        "/transaction/getUserTransactions2",
        "transactions",
        "get_user_transactions_v2",
        EndpointSafety.READ,
    ),
    _r(
        "/transaction/getTopCashFlowTransactions",
        "transactions",
        "get_top_cashflow_transactions",
        EndpointSafety.READ,
    ),
    _r(
        "/transaction/getTransactionTypes",
        "transactions",
        "get_transaction_types",
        EndpointSafety.READ,
    ),
    _r(
        "/transaction/createUserTransaction",
        "transactions",
        "create_user_transaction",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transaction/updateUserTransaction",
        "transactions",
        "update_user_transaction_v1",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transaction/updateUserTransaction2",
        "transactions",
        "update_user_transaction",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transaction/updateUserTransactions",
        "transactions",
        "update_user_transactions_v1",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transaction/updateUserTransactions2",
        "transactions",
        "update_user_transactions",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transaction/updateTransactionSplits",
        "transactions",
        "update_transaction_splits",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transaction/cancelTransaction",
        "transactions",
        "cancel_transaction",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transaction/removeTransactionImage",
        "transactions",
        "remove_transaction_image",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transaction/deleteManualTransaction",
        "transactions",
        "delete_manual_transaction",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transaction/getRecentTransactionsByAccounts",
        "transactions",
        "get_recent_transactions_by_accounts",
        EndpointSafety.READ,
    ),
    _r(
        "/transaction/getAggregatedNetworthTransactions",
        "transactions",
        "get_aggregated_networth_transactions",
        EndpointSafety.READ,
    ),
    _r(
        "/recurringTransaction/getRecurringTransactions",
        "transactions",
        "get_recurring_transactions",
        EndpointSafety.READ,
    ),
    _r(
        "/recurringTransaction/deleteRecurringTransaction",
        "transactions",
        "delete_recurring_transaction",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/transactioncategory/getCategories", "categories", "get_categories", EndpointSafety.READ),
    _r(
        "/transactioncategory/addCategory",
        "categories",
        "add_category",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transactioncategory/updateCategory",
        "categories",
        "update_category",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/transactioncategory/removeCategory",
        "categories",
        "remove_category",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/transactiontag/getTags", "tags", "get_tags", EndpointSafety.READ),
    _r("/transactiontag/addTag", "tags", "add_tag", EndpointSafety.DASHBOARD_MUTATION),
    _r("/transactiontag/updateTag", "tags", "update_tag", EndpointSafety.DASHBOARD_MUTATION),
    _r("/transactiontag/removeTag", "tags", "remove_tag", EndpointSafety.DASHBOARD_MUTATION),
    # --- Cashflow, Spending, Budgets, Savings & Read-Only Transfers ---
    _r("/account/getUserSpending", "cashflow", "get_user_spending", EndpointSafety.READ),
    _r(
        "/account/setTargetSpending",
        "cashflow",
        "set_target_spending",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/account/getTargetSaving", "cashflow", "get_target_saving", EndpointSafety.READ),
    _r(
        "/account/setTargetSaving",
        "cashflow",
        "set_target_saving",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/account/getAnnualCashFlow", "cashflow", "get_annual_cashflow", EndpointSafety.READ),
    _r(
        "/account/getAnnualCashFlowWithWhatIf",
        "cashflow",
        "get_annual_cashflow_what_if",
        EndpointSafety.READ,
    ),
    _r(
        "/account/getRetirementCashFlow", "cashflow", "get_retirement_cashflow", EndpointSafety.READ
    ),
    _r(
        "/account/setRetirementCashFlow",
        "cashflow",
        "set_retirement_cashflow",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/account/updateRetirementCashFlow",
        "cashflow",
        "update_retirement_cashflow",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/userBudget/getUserBudget", "cashflow", "get_user_budget", EndpointSafety.READ),
    _r(
        "/userBudget/addUserBudget",
        "cashflow",
        "add_user_budget",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/userBudget/updateUserBudget",
        "cashflow",
        "update_user_budget",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/categoryBudget/getCategoryBudgets",
        "cashflow",
        "get_category_budgets",
        EndpointSafety.READ,
    ),
    _r(
        "/categoryBudget/getCategoryBudget",
        "cashflow",
        "get_category_budget",
        EndpointSafety.READ,
    ),
    _r(
        "/categoryBudget/addCategoryBudget",
        "cashflow",
        "add_category_budget",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/categoryBudget/updateCategoryBudget",
        "cashflow",
        "update_category_budget",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/categoryBudget/deleteCategoryBudget",
        "cashflow",
        "delete_category_budget",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/transfer/getTransfers", "transfers", "get_transfers", EndpointSafety.READ),
    _r("/transfer/getTransfersV3", "transfers", "get_transfers_v3", EndpointSafety.READ),
    _r("/transfer/getRecentTransfers", "transfers", "get_recent_transfers", EndpointSafety.READ),
    _r(
        "/transfer/getTransferInstructions",
        "transfers",
        "get_transfer_instructions",
        EndpointSafety.READ,
    ),
    _r(
        "/transfer/getAccountStateForTransfer",
        "transfers",
        "get_account_state_for_transfer",
        EndpointSafety.READ,
    ),
    _r(
        "/transfer/getTransferAdditionalFieldInfo",
        "transfers",
        "get_transfer_additional_fields",
        EndpointSafety.READ,
    ),
    # --- Retirement & Financial Planners (myLife & financialplanner) ---
    _r("/invest/getMyLife", "planners", "get_my_life_v1", EndpointSafety.READ),
    _r("/invest/getMyLife2", "planners", "get_my_life", EndpointSafety.READ),
    _r("/invest/getMyLifeInput", "planners", "get_my_life_input", EndpointSafety.READ),
    _r("/invest/getMyLifePlan", "planners", "get_my_life_plan", EndpointSafety.READ),
    _r("/invest/getMyLifePlans", "planners", "get_my_life_plans", EndpointSafety.READ),
    _r("/invest/getMyLifeGoals", "planners", "get_my_life_goals", EndpointSafety.READ),
    _r(
        "/invest/compareMyLifePlanInputsWithMaster",
        "planners",
        "compare_my_life_plan_inputs",
        EndpointSafety.READ,
    ),
    _r("/invest/getRetirementIncome", "planners", "get_retirement_income", EndpointSafety.READ),
    _r(
        "/invest/getRetirementPlanCheckData",
        "planners",
        "get_retirement_plan_check",
        EndpointSafety.READ,
    ),
    _r(
        "/invest/saveMyLifePlan", "planners", "save_my_life_plan", EndpointSafety.DASHBOARD_MUTATION
    ),
    _r(
        "/invest/deleteMyLifePlan",
        "planners",
        "delete_my_life_plan",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/invest/cloneMyLifePlan",
        "planners",
        "clone_my_life_plan",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/invest/cloneMyLifePlanMarketScenario",
        "planners",
        "clone_my_life_plan_scenario",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/invest/changeMyLifePlanStatus",
        "planners",
        "change_my_life_plan_status",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/invest/saveMyLifeGoals",
        "planners",
        "save_my_life_goals",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/invest/removeMyLifeGoals",
        "planners",
        "remove_my_life_goals",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/financialplanner/getFinancialPlanner",
        "planners",
        "get_financial_planner",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/getEmergencySavingsHistory",
        "planners",
        "get_emergency_savings_history",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/getDebtPaymentHistory",
        "planners",
        "get_debt_payment_history",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/getCashFlowPlannerInput",
        "planners",
        "get_cashflow_planner_input",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/runCashFlowPlanner",
        "planners",
        "run_cashflow_planner",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/saveCashFlowPlanner",
        "planners",
        "save_cashflow_planner",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/financialplanner/getCollegePlannerInput",
        "planners",
        "get_college_planner_input",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/getStateAverageTuitions",
        "planners",
        "get_state_average_tuitions",
        EndpointSafety.READ,
    ),
    _r("/financialplanner/searchCollege", "planners", "search_college", EndpointSafety.READ),
    _r(
        "/financialplanner/runCollegePlanner",
        "planners",
        "run_college_planner",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/saveCollegePlanner",
        "planners",
        "save_college_planner",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/financialplanner/getInsurancePlannerInput",
        "planners",
        "get_insurance_planner_input",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/runInsurancePlanner",
        "planners",
        "run_insurance_planner",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/saveInsurancePlanner",
        "planners",
        "save_insurance_planner",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/financialplanner/getEstatePlannerInput",
        "planners",
        "get_estate_planner_input",
        EndpointSafety.READ,
    ),
    _r("/financialplanner/runEstatePlanner", "planners", "run_estate_planner", EndpointSafety.READ),
    _r(
        "/financialplanner/saveEstatePlanner",
        "planners",
        "save_estate_planner",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/financialplanner/get401kPlannerInput",
        "planners",
        "get_401k_planner_input",
        EndpointSafety.READ,
    ),
    _r(
        "/financialplanner/save401kPlanner",
        "planners",
        "save_401k_planner",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/strategy/getRiskToleranceInput",
        "planners",
        "get_risk_tolerance_input",
        EndpointSafety.READ,
    ),
    _r("/strategy/runRiskToleranceRec", "planners", "run_risk_tolerance", EndpointSafety.READ),
    _r(
        "/strategy/saveRiskToleranceRec",
        "planners",
        "save_risk_tolerance",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/emergencyFund/api/getEmergencyFund",
        "planners",
        "get_emergency_fund",
        EndpointSafety.READ,
    ),
    _r(
        "/emergencyFund/api/saveEmergencyFund",
        "planners",
        "save_emergency_fund",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/userDebt/getUserDebtInfo", "planners", "get_user_debt_info", EndpointSafety.READ),
    _r("/pcbgoal/getCashGoals", "planners", "get_cash_goals", EndpointSafety.READ),
    _r("/pcbgoal/getCashGoal", "planners", "get_cash_goal", EndpointSafety.READ),
    _r(
        "/pcbgoal/getGoalTransferHistory",
        "planners",
        "get_goal_transfer_history",
        EndpointSafety.READ,
    ),
    _r("/pcbgoal/create", "planners", "create_cash_goal", EndpointSafety.DASHBOARD_MUTATION),
    _r("/pcbgoal/update", "planners", "update_cash_goal", EndpointSafety.DASHBOARD_MUTATION),
    _r("/pcbgoal/delete", "planners", "delete_cash_goal", EndpointSafety.DASHBOARD_MUTATION),
    _r("/taxfiling/getTaxStatus", "planners", "get_tax_status", EndpointSafety.READ),
    _r("/taxfiling/getHistory", "planners", "get_tax_history", EndpointSafety.READ),
    _r(
        "/taxes/getRefundAndPaymentAccounts",
        "planners",
        "get_tax_refund_and_payment_accounts",
        EndpointSafety.READ,
    ),
    _r("/taxes/getTpoMilestone", "planners", "get_tax_tpo_milestone", EndpointSafety.READ),
    _r("/proposal/getProposals", "planners", "get_proposals", EndpointSafety.READ),
    _r("/proposal/getProposal", "planners", "get_proposal", EndpointSafety.READ),
    _r("/appointment/getAppointments", "profile", "get_appointments", EndpointSafety.READ),
    _r(
        "/appointment/getAllUserAppointments",
        "profile",
        "get_all_user_appointments",
        EndpointSafety.READ,
    ),
    # --- Profile, Household Persons, Messages & Documents ---
    _r("/profile/getUserProfile", "profile", "get_user_profile", EndpointSafety.READ),
    _r("/profile/getUserPreferences", "profile", "get_user_preferences", EndpointSafety.READ),
    _r("/profile/getUIPreferences", "profile", "get_ui_preferences", EndpointSafety.READ),
    _r("/profile/getFunnelAttributes", "profile", "get_funnel_attributes", EndpointSafety.READ),
    _r("/profile/getBoundDevices", "profile", "get_bound_devices", EndpointSafety.READ),
    _r("/profile/getDeviceDetails", "profile", "get_device_details", EndpointSafety.READ),
    _r("/profile/getAdvisor", "profile", "get_advisor", EndpointSafety.READ),
    _r(
        "/profile/getAdvisorInterviewInfo",
        "profile",
        "get_advisor_interview_info",
        EndpointSafety.READ,
    ),
    _r("/profile/getQuestionnaire", "profile", "get_questionnaire", EndpointSafety.READ),
    _r("/profile/getPostLoginAction", "profile", "get_post_login_action", EndpointSafety.READ),
    _r("/profile/getPCBRateData", "profile", "get_pcb_rate_data", EndpointSafety.READ),
    _r(
        "/profile/updateUserProfile",
        "profile",
        "update_user_profile",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/profile/updatePreferences",
        "profile",
        "update_preferences",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/profile/updateUIPreferences",
        "profile",
        "update_ui_preferences",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/profile/updateUserEmailPreferences",
        "profile",
        "update_email_preferences",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/profile/updateUserSitePreferences",
        "profile",
        "update_site_preferences",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/profile/updateUserContact",
        "profile",
        "update_user_contact",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/profile/updateAdvisorInterviewInfo",
        "profile",
        "update_advisor_interview_info",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/profile/updateQuestionnaire",
        "profile",
        "update_questionnaire",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/profile/bindDevice", "profile", "bind_device", EndpointSafety.DASHBOARD_MUTATION),
    _r("/profile/unbindDevice", "profile", "unbind_device", EndpointSafety.DASHBOARD_MUTATION),
    _r("/profile/updateDevice", "profile", "update_device", EndpointSafety.DASHBOARD_MUTATION),
    _r("/person/getPerson", "profile", "get_person", EndpointSafety.READ),
    _r("/person/getPersons", "profile", "get_persons", EndpointSafety.READ),
    _r(
        "/person/getPersonEventHistories",
        "profile",
        "get_person_event_histories",
        EndpointSafety.READ,
    ),
    _r("/person/createPerson", "profile", "create_person", EndpointSafety.DASHBOARD_MUTATION),
    _r("/person/updatePerson", "profile", "update_person", EndpointSafety.DASHBOARD_MUTATION),
    _r("/person/deletePerson", "profile", "delete_person", EndpointSafety.DASHBOARD_MUTATION),
    _r("/person/replacePerson", "profile", "replace_person", EndpointSafety.DASHBOARD_MUTATION),
    _r("/completeness/getMeterInfo2", "profile", "get_completeness_meter", EndpointSafety.READ),
    _r(
        "/completeness/updateMeterInfo",
        "profile",
        "update_completeness_meter",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/message/getUserMessages", "messages", "get_user_messages", EndpointSafety.READ),
    _r("/message/getInsights", "messages", "get_insights", EndpointSafety.READ),
    _r(
        "/message/updateUserMessages",
        "messages",
        "update_user_messages",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/message/addComment", "messages", "add_message_comment", EndpointSafety.DASHBOARD_MUTATION),
    _r("/message/getCoachCards", "messages", "get_coach_cards", EndpointSafety.READ),
    _r("/delegate/getPersonDelegates", "profile", "get_person_delegates", EndpointSafety.READ),
    _r(
        "/delegate/addPersonDelegate",
        "profile",
        "add_person_delegate",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/delegate/deletePersonDelegate",
        "profile",
        "delete_person_delegate",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/delegate/resendInvite",
        "profile",
        "resend_delegate_invite",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/filecabinet/getEdocuments", "documents", "get_edocuments", EndpointSafety.READ),
    _r(
        "/filecabinet/getMilestoneDocument",
        "documents",
        "get_milestone_document",
        EndpointSafety.READ,
    ),
    _r(
        "/filecabinet/updateDocument",
        "documents",
        "update_document",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/filecabinet/removeDocument",
        "documents",
        "remove_document",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/milestone/getUserMilestones2", "milestones", "get_user_milestones", EndpointSafety.READ),
    _r(
        "/milestone/getUserMilestonesHistory",
        "milestones",
        "get_user_milestones_history",
        EndpointSafety.READ,
    ),
    _r(
        "/milestone/getMilestoneSuggestions",
        "milestones",
        "get_milestone_suggestions",
        EndpointSafety.READ,
    ),
    _r(
        "/milestone/getUserCommunications",
        "milestones",
        "get_user_communications",
        EndpointSafety.READ,
    ),
    _r(
        "/milestone/updateUserMilestoneStatus",
        "milestones",
        "update_user_milestone_status",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r(
        "/milestone/updateUserMilestone",
        "milestones",
        "update_user_milestone",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    _r("/fptopic/getTopics", "milestones", "get_planning_topics", EndpointSafety.READ),
    _r("/fptopicuser/getUserTopics", "milestones", "get_user_planning_topics", EndpointSafety.READ),
    _r(
        "/fptopicuser/getTargetTopics",
        "milestones",
        "get_target_planning_topics",
        EndpointSafety.READ,
    ),
    _r(
        "/fptopicuser/updateUserTopics",
        "milestones",
        "update_user_planning_topics",
        EndpointSafety.DASHBOARD_MUTATION,
    ),
    # --- Structurally Forbidden Money Movement, Trades & Account Destruction ---
    _r(
        "/transfer/submitTransfer",
        "transfers",
        "submit_transfer",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/transfer/updateTransferInstruction",
        "transfers",
        "update_transfer_instruction",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/transfer/deleteTransferInstruction",
        "transfers",
        "delete_transfer_instruction",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/transfer/captureAccountDetails",
        "transfers",
        "capture_transfer_account_details",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/verify/verifyTransfer",
        "transfers",
        "verify_transfer",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/invest/updateRecurringContribution",
        "transfers",
        "update_recurring_contribution",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/sponsor/createMoneyTransfer",
        "transfers",
        "sponsor_create_money_transfer",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/sponsor/updatePlanElections",
        "transfers",
        "sponsor_update_plan_elections",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/sponsor/acceptStrategy",
        "transfers",
        "sponsor_accept_strategy",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/strategy/selectStrategy",
        "transfers",
        "select_managed_strategy",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/empower/investment/fundtofundtransfer",
        "transfers",
        "empower_fund_to_fund_transfer",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/empower/investment/rebalance",
        "transfers",
        "empower_rebalance",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/empower/investment/save",
        "transfers",
        "empower_save_investment_election",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/mtr/executeTransaction",
        "transfers",
        "mtr_execute_transaction",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/enrollment/submitEnrollment",
        "enrollment",
        "submit_advisory_enrollment",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/enrollment/saveFunding",
        "enrollment",
        "save_enrollment_funding",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/pcbenrollment/createEnrollment",
        "enrollment",
        "pcb_create_enrollment",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/pcbenrollment/updateEnrollment",
        "enrollment",
        "pcb_update_enrollment",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/pcbenrollment/submitEnrollment",
        "enrollment",
        "pcb_submit_enrollment",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/pcbmicrodeposit/initiate",
        "enrollment",
        "pcb_microdeposit_initiate",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/pcbmicrodeposit/verify",
        "enrollment",
        "pcb_microdeposit_verify",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/empower/enrollment/submit",
        "enrollment",
        "empower_enrollment_submit",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/empower/enrollment/agreement/sign",
        "enrollment",
        "empower_sign_agreement",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/empower/enrollment/fund/save",
        "enrollment",
        "empower_enrollment_fund_save",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/profile/deleteUser",
        "profile",
        "delete_user_account",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/pcbgoal/moveCashGoalBalance",
        "transfers",
        "pcb_move_cash_goal_balance",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/pcbaccount/closeManagedCashUserAccount",
        "accounts",
        "pcb_close_managed_cash_account",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/pcbaccount/captureAccountDetails2",
        "transfers",
        "pcb_capture_account_details",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/rollover/createRolloverWithCap",
        "transfers",
        "create_rollover_with_cap",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/rollover/submitRolloverWithCap",
        "transfers",
        "submit_rollover_with_cap",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/rollover/cancelRolloverWithCap",
        "transfers",
        "cancel_rollover_with_cap",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/trades/receiveTrades",
        "transfers",
        "receive_trades",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/v1/transfercheck/submitTransfers",
        "transfers",
        "transfercheck_submit_transfers",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/enrollment/submitEnrollment2",
        "enrollment",
        "submit_advisory_enrollment_v2",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/enrollment/saveFunding2",
        "enrollment",
        "save_enrollment_funding_v2",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/enrollment/deleteFunding",
        "enrollment",
        "delete_enrollment_funding",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/empower/enrollment/v3/submit",
        "enrollment",
        "empower_enrollment_v3_submit",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
    _r(
        "/empower/sps/enrollment/v1/submit",
        "enrollment",
        "empower_sps_enrollment_v1_submit",
        EndpointSafety.FORBIDDEN_MONEY_MOVEMENT,
    ),
)

ROUTE_CATALOG: dict[str, RouteSpec] = {spec.path: spec for spec in _ROUTE_LIST}
_CASEFOLD_ROUTE_CATALOG: dict[str, RouteSpec] = {spec.path.lower(): spec for spec in _ROUTE_LIST}


def lookup_route(
    path: str,
    *,
    unknown_policy: UnknownRoutePolicy = UnknownRoutePolicy.TREAT_AS_DASHBOARD_MUTATION,
) -> RouteSpec | None:
    """Look up a route in ROUTE_CATALOG (case-insensitively), applying unknown_policy if absent."""
    normalized = normalize_rpc_path(path)
    spec = ROUTE_CATALOG.get(normalized) or _CASEFOLD_ROUTE_CATALOG.get(normalized.lower())
    if spec is not None:
        return spec

    if unknown_policy == UnknownRoutePolicy.BLOCK_UNCATALOGED:
        return None

    fallback_safety = (
        EndpointSafety.READ
        if unknown_policy == UnknownRoutePolicy.TREAT_AS_READ
        else EndpointSafety.DASHBOARD_MUTATION
    )
    parts = [segment for segment in normalized.split("/") if segment]
    domain = parts[0] if parts else "custom"
    action = parts[-1] if parts else "unknown"
    return RouteSpec(path=normalized, domain=domain, action=action, safety=fallback_safety)


def serialize_routes(domain: str | None = None) -> list[dict[str, str]]:
    """Project cataloged routes (optionally filtered by domain) as JSON-ready dictionaries."""
    clean_domain = (domain or "").strip()
    return [
        {
            "path": spec.path,
            "domain": spec.domain,
            "action": spec.action,
            "safety": spec.safety.value,
        }
        for spec in ROUTE_CATALOG.values()
        if not clean_domain or spec.domain == clean_domain
    ]
