# MCP server

`personal-capital-mcp` exposes Empower Personal Dashboard operations using the Model Context Protocol, over stdio or a public URL served through Cloudflare Tunnel.

## Install and run

```powershell
uv pip install "personal-capital-py[mcp]"
personal-capital-mcp --mutation-policy dry_run
```

Over stdio, the server caps mutations at `dry_run` by default. Pass `--mutation-policy live_write` explicitly to allow dashboard writes. `FORBIDDEN_MONEY_MOVEMENT` routes remain blocked regardless of the configured policy.

## Remote clients over Cloudflare

Clients that connect from the cloud, such as claude.ai custom connectors, cannot launch a stdio server. Publish it over HTTPS instead:

```powershell
personal-capital-mcp --transport cloudflare
```

The server listens on a loopback port and runs `cloudflared` to publish it. Clients sign in with OAuth through Cloudflare Access.

!!! warning
    The server is reachable from the public internet while the command is running, and Cloudflare decrypts the traffic in transit. Whoever signs in as the configured email can read your financial data and change your dashboard.

### Set up Cloudflare

You need a domain on Cloudflare, a Zero Trust organization, and [`cloudflared`](https://developers.cloudflare.com/tunnel/downloads/) on `PATH`.

1. Create the tunnel and its DNS record:

    ```shell
    cloudflared tunnel login
    cloudflared tunnel create personal-capital
    cloudflared tunnel route dns personal-capital mcp.example.com
    ```

2. In Zero Trust, add a self-hosted Access application for the whole hostname, with no path, and a policy that allows only your email. Make sure an enabled login method signs you in as that email. One-time PIN works for any address.
3. In the application's advanced settings, turn on [Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/) and allow the redirect URI `https://claude.ai/api/mcp/auth_callback`. Allow loopback clients too if you use Claude Code.
4. Describe both in `~/.personal-capital/cloudflare.json`, with mode `0600`:

    ```json
    {
      "hostname": "mcp.example.com",
      "tunnel_id": "<tunnel UUID>",
      "team_domain": "<team>.cloudflareaccess.com",
      "audience": "<application audience (AUD) tag>",
      "email": "you@example.com"
    }
    ```

5. Start the server and add `https://mcp.example.com/mcp` as a connector.

The server checks the signature, audience, issuer, expiry, and email of every request's Access token, so a mistake in the Access policy does not open it to other people.

### Run it as a systemd service

On Linux or WSL, install the package and the [user unit](https://github.com/pedropaulovc/personal-capital/blob/main/contrib/systemd/personal-capital-mcp.service):

```shell
uv tool install "personal-capital-py[mcp]"
mkdir -p ~/.config/systemd/user
curl -fsSL -o ~/.config/systemd/user/personal-capital-mcp.service \
  https://raw.githubusercontent.com/pedropaulovc/personal-capital/main/contrib/systemd/personal-capital-mcp.service
systemctl --user daemon-reload
systemctl --user enable --now personal-capital-mcp
loginctl enable-linger
```

The service uses the session in `~/.personal-capital` of its own Linux user, so sign in there first. To let it sign in again after the session expires, put `EMPOWER_USERNAME` and `EMPOWER_PASSWORD` in `~/.config/personal-capital/mcp.env` with mode `0600`. Read its logs with `journalctl --user -u personal-capital-mcp`.

### Differences from stdio

- Dashboard writes are live (`live_write`) by default. Pass `--mutation-policy read_only` or `dry_run` to restrict them. Money movement stays blocked.
- To revoke access, revoke the session or change the policy in Cloudflare Access.
- `discover_spa_routes` is not available, because it reads local file paths chosen by the client.
- The URL works only while the command is running.
- The server identifies itself as "Personal Capital", but claude.ai names custom connectors after the URL. Set the name yourself when you add the connector.

## Logs and telemetry

The server logs every tool call to stderr, with its arguments redacted and shortened:

```text
2026-12-23 09:14:02,120 INFO personal_capital.mcp_server: tool list_accounts started args={}
2026-12-23 09:14:06,481 INFO personal_capital.mcp_server: tool list_accounts ok in 4361 ms accounts=12
```

See [Telemetry](telemetry.md) to export traces, metrics, and logs.

## What it exposes

The server registers 34 tools covering accounts, holdings, quotes, performance, histories, transactions (including splits and recurring entries), categories, tags, cashflow, budgets, planners, profile, and route catalog inspection.

Each tool is annotated as read-only or destructive, so clients can group them and set approvals separately. Every tool that accepts `execution_mode` counts as destructive, including `call_cataloged_rpc`.

Credential-bearing authentication routes are excluded from MCP tool dispatch.
