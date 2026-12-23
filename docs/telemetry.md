# Telemetry

Install the `otel` extra to send traces, metrics, and logs from `pc` and `personal-capital-mcp` to an OpenTelemetry collector over OTLP/HTTP:

```powershell
uv pip install "personal-capital-py[otel]"
```

The default endpoint is `http://127.0.0.1:18890`. `pc` exports nothing when no collector is listening there. The standard variables apply:

| Variable | Effect |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Send to another collector, for example `http://127.0.0.1:4318` |
| `OTEL_SERVICE_NAME` | Replace the service name (`pc` or `personal-capital-mcp`) |
| `OTEL_SDK_DISABLED=true` | Turn export off |

## What is sent

- Traces: one span per `pc` command or MCP request, with child spans for Empower calls, pacing delays, and session refreshes.
- Metrics: `pc.rpc.requests`, `pc.rpc.duration_ms`, `pc.pacing.wait_ms`, `pc.circuit.trips`, `pc.csrf.rotations`, `pc.session.refreshes`, `pc.mcp.tool_calls`, and `pc.mcp.tool_duration_ms`.
- Logs: Empower calls, tool calls with their arguments, session refreshes, and failures.

Passwords, tokens, emails, phone numbers, and SSNs are redacted. Tool arguments can still contain amounts, descriptions, and transaction IDs, so send them only to a collector you trust.

Importing `personal_capital` as a library never configures exporters. It uses whatever OpenTelemetry providers your application installs.
