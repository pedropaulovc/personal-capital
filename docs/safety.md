# Safety and cassettes

Every route in `ROUTE_CATALOG` (311 routes) carries an `EndpointSafety` tier:

- `READ`: portfolio, history, transaction, planner, profile, and read-only transfer queries.
- `AUTH_FLOW`: `MYERIRA` MultiAuth and legacy `identifyUser` / MFA endpoints.
- `DASHBOARD_MUTATION`: blocked under `MutationPolicy.READ_ONLY`, simulated under `MutationPolicy.DRY_RUN`, and executed under `MutationPolicy.LIVE_WRITE`.
- `FORBIDDEN_MONEY_MOVEMENT`: money transfers (`submitTransfer`), microdeposits, trade or rebalance execution, and `deleteUser`. Blocked under all policies.

## Anti-bot protections

- Chrome TLS and HTTP/2 impersonation via `curl_cffi` by default (`CurlCffiTransport`).
- Human-paced jitter controller (`PacingController`) defaulting to 2.5 to 6.0 seconds between requests and a 12 requests per minute cap.
- Persistent `0600` circuit breaker (`CircuitBreaker`) that opens on HTTP `403`, HTTP `429`, `cf-mitigated: challenge`, or unexpected HTML responses. Reset manually with `pc auth reset-circuit` after confirming the account is healthy.

## PII scrubbing and cassettes

`FixtureScrubber` replaces identifiers, emails, account numbers, tokens, and sensitive fields with deterministic synthetic placeholders before writing cassettes via `CassetteStore`. Replay tests run offline through `ReplayTransport` with no network access and no modification to cached disk sessions.
