# personal-capital

Typed read/write Python library (`import personal_capital`), CLI (`pc`), static SPA route scanner, and policy-gated MCP server for **Empower Personal Dashboard** (`https://ira.empower-retirement.com/dashboard/`).

> **Unofficial client.** Not affiliated with or endorsed by Empower. Automated traffic against Empower can trigger Cloudflare bot challenges or account restrictions; this library defaults to browser-first session bootstrap, Chrome TLS impersonation (`curl_cffi`), human-paced jitter (`2.5–6.0s`), and a persistent `403`/`429`/`cf-mitigated` circuit breaker.

## Quick Setup

```powershell
uv sync --dev
uv run pytest
```

## Architecture Highlights

- **Stealth & Anti-Bot Safety**: `curl_cffi` Chrome TLS/HTTP2 impersonation (plus optional Playwright headed-browser `fetch()` transport), `PacingController` token-bucket + Gaussian jitter, and persistent `CircuitBreaker` that halts immediately on Cloudflare `cf-mitigated: challenge`, HTTP `403`, or HTTP `429`.
- **Structural Mutation Guardrails**: Every known Empower RPC route is classified by safety tier (`READ`, `AUTH_FLOW`, `DASHBOARD_MUTATION`, `FORBIDDEN_MONEY_MOVEMENT`). Real-money transfer submission and trade execution routes are blocked structurally; dashboard mutations respect `MutationPolicy` (`READ_ONLY`, `DRY_RUN`, `LIVE_WRITE`).
- **Record-Once, Test-Forever**: Built-in `FixtureScrubber` deterministically anonymizes PII, tokens, cookies, and account IDs (preserving relational ID joins across endpoints) for offline cassette replay.
- **OpenTelemetry Instrumentation**: Built-in spans, counters, and latency/pacing histograms under `personal_capital`, paired with automatic secret/PII payload redaction.
