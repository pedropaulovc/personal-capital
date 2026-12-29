# Changelog

All notable changes to `personal-capital` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `personal-capital-mcp --transport cloudflare` publishes the MCP server on your own domain with Cloudflare Tunnel. Clients sign in with OAuth through Cloudflare Access, and only the configured email is served. A systemd user unit is in `contrib/systemd/`.
- With the `[otel]` extra, `pc` and `personal-capital-mcp` send traces, metrics, and logs to an OpenTelemetry collector, by default `http://127.0.0.1:18890`.
- `personal-capital-mcp` logs each tool call to stderr: name, redacted arguments, outcome, duration, and result counts.
- `pc` and `personal-capital-mcp` sign in again and retry once when the session has expired, using `EMPOWER_USERNAME` and `EMPOWER_PASSWORD`. Library users opt in with `client.auth.enable_session_refresh(credentials)`.

### Fixed

- `pc auth browser` no longer saves a session before sign-in completes, which made every later call fail with "Session not authenticated". It also records the account, which automatic sign-in needs.
- `pc auth browser` closes the circuit breaker after a successful sign-in, so `pc auth reset-circuit` is no longer needed after a Cloudflare challenge.
- `pc holdings classified` returns the asset-class breakdown again instead of failing on Empower's sign-in page.
- An Empower redirect to its sign-in page no longer opens the circuit breaker, which blocked all requests for 15 minutes.

### Removed

- `personal-capital-mcp --transport tailscale` and its bearer token. Use `--transport cloudflare`, then delete `~/.personal-capital/mcp_token`.

## [1.1.0] - 2026-12-22

### Added

- `personal-capital-mcp --transport tailscale` publishes the MCP server over bearer-token-protected HTTPS with Tailscale Funnel, with `live_write` as its default mutation policy.
- MCP tools carry `readOnlyHint` and `destructiveHint` annotations, so clients can group read and write tools.
- The MCP server reports its title ("Personal Capital"), description, website, and package version to clients.
- `pc auth browser --channel` selects the browser (`auto`, `chrome`, `msedge`, or `chromium`), and `--cdp-url` attaches to one that is already running.

### Changed

- `pc auth browser` uses installed Chrome, then Edge, and falls back to bundled Chromium only when neither is available.

### Fixed

- Browser sign-in no longer fails with correct credentials because Empower rejected the bundled Chromium.
- Sign-in failures during `pc auth browser` now print redacted diagnostics.

## [1.0.0] - 2026-12-20

First stable release of `personal-capital`, packaging the Python library, `pc` CLI, `personal-capital-mcp` server, and offline SPA route scanner.

### Added

- Core RPC engine with Chrome TLS and HTTP/2 impersonation (`curl_cffi`), Playwright fetch transport, and offline cassette replay transport (`ReplayTransport`).
- Persistent `0600` circuit breaker (`CircuitBreaker`) and human-paced request jitter (`PacingController`) defaulting to 2.5 to 6.0 seconds spacing and 12 requests per minute.
- Deterministic PII scrubbing (`FixtureScrubber`) and cassette recording/replay (`CassetteStore`) with `ResponseOrigin` tracking (`LIVE_NETWORK`, `OFFLINE_REPLAY`, `RECORD_CACHE_HIT`).
- Session store (`0600` permissions, RFC 6265 cookie domains and paths, rotated `csrf`, `lastServerChangeId`, per-install `device_fingerprint`) with headed Playwright bootstrap, cURL, HAR, Playwright `storageState`, and `MYERIRA` / legacy login importers.
- Read services and frozen lossless models preserving unmapped wire fields (`extra_fields`) for accounts, investments, holdings, histories, transactions, categories, tags, cashflow, budgets, planners, and profile data.
- Safe dashboard write services gated by `MutationPolicy` (`READ_ONLY`, `DRY_RUN`, `LIVE_WRITE`), including manual account CRUD, manual holding CRUD, transaction edits, bulk edits, transaction splits/unsplits, custom categories and tags, budget CRUD, and planner updates.
- Structural blocking of `FORBIDDEN_MONEY_MOVEMENT` routes across all policies.
- Full `pc` CLI emitting deterministic JSON with exact `Decimal` strings.
- Policy-gated `personal-capital-mcp` stdio server (34 tools, capped at `dry_run` by default, credential routes excluded).
- Offline static SPA JS/HAR bundle route discovery (`pc discover-routes`) over the 311-route `ROUTE_CATALOG`.
- Read the Docs / MkDocs documentation site (`mkdocs.yml`, `.readthedocs.yaml`, `docs/`) and GitHub Actions release workflow using PyPI Trusted Publishing (OIDC).
- Package `__version__` attribute exported from `personal_capital`.

### Fixed

- Aligned `tagName` and nested profile shapes with live Empower wire responses.
- Guarded `persist_if_rotated` against CSRF wipes and empty cookie jars.
- Isolated `RECORD_ONCE` and `REPLAY_ONLY` runs from disk `session.json` persistence.
- Handled list and dict `linkedAccounts` shapes in `FixtureScrubber`.
- Hardened HAR pre-auth filtering, cURL quoting, Windows backslash handling in `.env`, and cookie trust boundaries.
