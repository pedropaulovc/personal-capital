"""Enumerations representing state, policy, and domain classifications across personal_capital."""

from __future__ import annotations

from enum import StrEnum


class PacingProfile(StrEnum):
    """Human-like request pacing profile applied before outbound network calls."""

    STEALTH = "stealth"
    INTERACTIVE = "interactive"
    OFF = "off"


class PacingSafetyGate(StrEnum):
    """Safety enforcement controlling whether PacingProfile.OFF is permitted."""

    ENFORCE_REPLAY_ONLY = "enforce_replay_only"
    ALLOW_UNPACED_LIVE_OVERRIDE = "allow_unpaced_live_override"


class TransportKind(StrEnum):
    """Underlying HTTP execution mechanism."""

    CURL_CFFI = "curl_cffi"
    PLAYWRIGHT_FETCH = "playwright_fetch"
    REPLAY = "replay"


class BrowserChannel(StrEnum):
    """Chromium browser channel used when launching headed Playwright sessions."""

    AUTO = "auto"
    CHROME = "chrome"
    MSEDGE = "msedge"
    CHROMIUM = "chromium"


class HttpMethod(StrEnum):
    """HTTP verb supported by the transport and RPC layers."""

    GET = "GET"
    POST = "POST"


class PayloadEncoding(StrEnum):
    """Serialization format for HTTP request bodies."""

    FORM_URLENCODED = "form_urlencoded"
    JSON = "json"
    EMPTY = "empty"


class CircuitState(StrEnum):
    """Lifecycle state of the anti-bot circuit breaker."""

    CLOSED = "closed"
    OPEN = "open"


class CircuitTripReason(StrEnum):
    """Cause recorded when the anti-bot circuit breaker trips open."""

    NONE = "none"
    CLOUDFLARE_CHALLENGE = "cloudflare_challenge"
    HTTP_FORBIDDEN = "http_forbidden"
    HTTP_RATE_LIMITED = "http_rate_limited"
    UNEXPECTED_HTML_CHALLENGE = "unexpected_html_challenge"
    AUTH_LOCKOUT = "auth_lockout"


class EndpointSafety(StrEnum):
    """Structural safety tier assigned to each Empower RPC endpoint."""

    READ = "read"
    AUTH_FLOW = "auth_flow"
    DASHBOARD_MUTATION = "dashboard_mutation"
    FORBIDDEN_MONEY_MOVEMENT = "forbidden_money_movement"


class UnknownRoutePolicy(StrEnum):
    """Policy governing calls to RPC paths absent from the static route catalog."""

    TREAT_AS_DASHBOARD_MUTATION = "treat_as_dashboard_mutation"
    TREAT_AS_READ = "treat_as_read"
    BLOCK_UNCATALOGED = "block_uncataloged"


class McpTransport(StrEnum):
    """How `personal-capital-mcp` is exposed to MCP clients."""

    STDIO = "stdio"
    CLOUDFLARE = "cloudflare"


class MutationPolicy(StrEnum):
    """Caller-configured write policy enforced by RpcClient."""

    READ_ONLY = "read_only"
    DRY_RUN = "dry_run"
    LIVE_WRITE = "live_write"


class ExecutionStatus(StrEnum):
    """Outcome indicating whether an RPC call hit the transport or was skipped by dry-run."""

    EXECUTED = "executed"
    DRY_RUN_SKIPPED = "dry_run_skipped"


class HeaderStatus(StrEnum):
    """Success or failure status parsed from Empower's spHeader envelope."""

    SUCCESS = "success"
    FAILURE = "failure"


class ContextOwnership(StrEnum):
    """Lifecycle ownership of a Playwright browser or browser context."""

    BORROWED = "borrowed"
    OWNED = "owned"


class EnvelopeCheckMode(StrEnum):
    """Controls how RpcClient treats spHeader.success == False responses."""

    RAISE_ON_FAILURE = "raise_on_failure"
    RETURN_ENVELOPE = "return_envelope"


class CassetteMode(StrEnum):
    """VCR cassette recording and replay mode."""

    PASSTHROUGH = "passthrough"
    REPLAY_ONLY = "replay_only"
    RECORD_ONCE = "record_once"
    RECORD_OVERWRITE = "record_overwrite"


class AuthPhase(StrEnum):
    """Explicit state in the multi-step Empower authentication state machine."""

    UNAUTHENTICATED = "unauthenticated"
    CSRF_ACQUIRED = "csrf_acquired"
    USER_IDENTIFIED = "user_identified"
    TOKEN_ISSUED = "token_issued"
    CHALLENGE_SENT = "challenge_sent"
    MFA_VERIFIED = "mfa_verified"
    SESSION_AUTHENTICATED = "session_authenticated"
    SESSION_EXPIRED = "session_expired"
    REJECTED = "rejected"


class AuthFlowKind(StrEnum):
    """Authentication protocol variant against Empower Personal Dashboard."""

    AUTO = "auto"
    UNIFIED_MYERIRA = "unified_myerira"
    LEGACY_IDENTIFY = "legacy_identify"


class ChallengeChannel(StrEnum):
    """Out-of-band verification channel supported by Empower."""

    SMS = "sms"


class DeviceBinding(StrEnum):
    """Controls whether authentication binds the client device to bypass future MFA prompts."""

    BIND = "bind"
    EPHEMERAL = "ephemeral"


class PromptPolicy(StrEnum):
    """Controls whether interactive terminal prompts are permitted."""

    INTERACTIVE = "interactive"
    NON_INTERACTIVE = "non_interactive"


class CookieSecurity(StrEnum):
    """TLS transport scope of a persisted RFC6265 cookie."""

    SECURE_ONLY = "secure_only"
    ANY_SCHEME = "any_scheme"


class SessionPersistence(StrEnum):
    """Controls whether SessionStore persists state to disk or keeps it strictly in memory."""

    DISK = "disk"
    MEMORY = "memory"


class SessionRefreshStatus(StrEnum):
    """Whether an expired saved session may be replaced by an automatic sign-in."""

    ALLOWED = "allowed"
    BLOCKED = "blocked"


class BalanceNature(StrEnum):
    """Financial sign classification of an account."""

    ASSET = "asset"
    LIABILITY = "liability"


class AccountOrigin(StrEnum):
    """How an account was created in Empower Personal Dashboard."""

    AGGREGATED = "aggregated"
    MANUAL = "manual"


class AccountLifecycle(StrEnum):
    """Active or closed lifecycle status of an account."""

    OPEN = "open"
    CLOSED = "closed"


class AccountCategoryGroup(StrEnum):
    """Normalized high-level dashboard grouping for an account."""

    CASH = "cash"
    INVESTMENT = "investment"
    CREDIT = "credit"
    LOAN = "loan"
    MORTGAGE = "mortgage"
    OTHER = "other"


class BalancePrecision(StrEnum):
    """Indicates whether a historical daily balance reading is exact or interpolated by Empower."""

    EXACT = "exact"
    APPROXIMATE = "approximate"


class CashflowDirection(StrEnum):
    """Cashflow direction of a transaction."""

    INFLOW = "inflow"
    OUTFLOW = "outflow"
    NEUTRAL = "neutral"


class SpendingInterval(StrEnum):
    """Aggregation interval accepted by /account/getUserSpending."""

    WEEK = "WEEK"
    MONTH = "MONTH"
    YEAR = "YEAR"


class CookieIsolation(StrEnum):
    """Controls whether a GET request isolates its cookie jar from unauthenticated Set-Cookie."""

    SHARED_JAR = "shared_jar"
    ISOLATED_IF_AUTHENTICATED = "isolated_if_authenticated"


class ScrubScope(StrEnum):
    """Identifies whether FixtureScrubber is scrubbing a request payload or a response value."""

    RESPONSE = "response"
    REQUEST = "request"


class IdMappingMode(StrEnum):
    """Controls whether FixtureScrubber remaps, peeks, registers, or preserves IDs."""

    REMAP_IDS = "remap_ids"
    PEEK_EXISTING_IDS = "peek_existing_ids"
    REGISTER_LOADED_IDS = "register_loaded_ids"
    PRESERVE_IDS = "preserve_ids"


class TransactionStatus(StrEnum):
    """Settlement state of a transaction."""

    POSTED = "posted"
    PENDING = "pending"
    CANCELLED = "cancelled"
    UNKNOWN = "unknown"


class EditabilityState(StrEnum):
    """Indicates whether Empower permits user edits on a transaction."""

    EDITABLE = "editable"
    LOCKED = "locked"


class CashManagerInclusion(StrEnum):
    """Indicates whether a transaction is counted in Empower Cash Manager / budgeting."""

    INCLUDED = "included"
    EXCLUDED = "excluded"


class CategoryKind(StrEnum):
    """High-level accounting bucket of a transaction category."""

    INCOME = "income"
    EXPENSE = "expense"
    TRANSFER = "transfer"
    UNCATEGORIZED = "uncategorized"


class SortOrder(StrEnum):
    """Deterministic client-side ordering for chronological records."""

    DESCENDING = "descending"
    ASCENDING = "ascending"


class ConsolidationMode(StrEnum):
    """Controls whether /invest/getHoldings consolidates identical tickers across accounts."""

    PER_ACCOUNT = "per_account"
    CONSOLIDATED = "consolidated"


class MessageReadStatus(StrEnum):
    """Viewed state of an Empower user notification or insight."""

    UNREAD = "unread"
    VIEWED = "viewed"


class RefreshDetailMode(StrEnum):
    """Controls standard vs extended institution refresh details."""

    STANDARD = "standard"
    EXTENDED = "extended"


class DuplicateHandling(StrEnum):
    """Controls whether a transaction is flagged as a duplicate."""

    KEEP_NORMAL = "keep_normal"
    MARK_DUPLICATE = "mark_duplicate"


class EmptyMappingPolicy(StrEnum):
    """Controls whether a validated mapping may have zero non-None user fields."""

    REJECT_EMPTY = "reject_empty"
    ALLOW_EMPTY = "allow_empty"


class OutputFormat(StrEnum):
    """CLI serialization format."""

    JSON = "json"
    TABLE = "table"


class RawFieldInclusion(StrEnum):
    """Controls whether raw upstream `.raw` dictionaries are included in serialized output."""

    OMIT_RAW = "omit_raw"
    INCLUDE_RAW = "include_raw"


class RouteCatalogMatch(StrEnum):
    """Comparison outcome of a bundle-discovered route against `ROUTE_CATALOG`."""

    CATALOGED = "cataloged"
    UNCATALOGED = "uncataloged"
    CASE_DRIFT = "case_drift"


class ResponseOrigin(StrEnum):
    """Distinguishes live HTTP responses, offline replay, and RECORD_ONCE cache hits."""

    LIVE_NETWORK = "live_network"
    OFFLINE_REPLAY = "offline_replay"
    RECORD_CACHE_HIT = "record_cache_hit"


class TransactionSplitState(StrEnum):
    """Indicates whether a transaction carries categorized child split allocations."""

    UNSPLIT = "unsplit"
    SPLIT = "split"


class DuplicateState(StrEnum):
    """Upstream duplicate-detection classification on a transaction."""

    NORMAL = "normal"
    DUPLICATE = "duplicate"


class TransactionEditState(StrEnum):
    """Indicates whether a transaction has been modified by the user."""

    UNEDITED = "unedited"
    USER_EDITED = "user_edited"


class CreditDebitKind(StrEnum):
    """Explicit upstream credit/debit sign indicator on a transaction."""

    UNSPECIFIED = "unspecified"
    CREDIT = "credit"
    DEBIT = "debit"


class TransactionAccountingFlag(StrEnum):
    """Lossless upstream boolean accounting flags reported on a transaction."""

    CASH_IN = "cash_in"
    CASH_OUT = "cash_out"
    INCOME = "income"
    SPENDING = "spending"
    CREDIT = "credit"
    DEBIT = "debit"
    INTEREST = "interest"
    COST = "cost"


class AccountCapabilityFlag(StrEnum):
    """Lossless upstream account capability and attribute flags from `/newaccount/getAccounts2`."""

    ON_US = "on_us"
    ON_US_BANK = "on_us_bank"
    ACCOUNT_NUMBER_VALIDATED = "account_number_validated"
    USED_IN_FUNDING = "used_in_funding"
    TAX_DEFERRED_OR_NON_TAXABLE = "tax_deferred_or_non_taxable"
    ESOG = "esog"
    PLAID_ACCOUNT = "plaid_account"
    HOME = "home"
    IAV_ELIGIBLE = "iav_eligible"
    TRANSFER_ELIGIBLE_FOR_FUNDING = "transfer_eligible_for_funding"
    EXCLUDE_FROM_HOUSEHOLD = "exclude_from_household"
    PAYMENT_FROM_CAPABLE = "payment_from_capable"


class HoldingPositionFlag(StrEnum):
    """Lossless upstream position flags on an investment holding."""

    CASH = "cash"
    SHORT = "short"


class ContactPriority(StrEnum):
    """Primary vs secondary priority of a user profile contact channel."""

    PRIMARY = "primary"
    SECONDARY = "secondary"


class BudgetMigrationState(StrEnum):
    """Indicates whether an existing user budget was migrated into the unified budget format."""

    UNMIGRATED = "unmigrated"
    MIGRATED = "migrated"
