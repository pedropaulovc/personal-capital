# Authentication and sessions

Sessions are stored at `~/.personal-capital/session.json` with `0600` file permissions. The store keeps RFC 6265 cookie domains and paths, rotated `csrf` tokens, `lastServerChangeId`, and a per-install `device_fingerprint`.

## Bootstrap options

Pick whichever flow fits your setup:

1. Headed browser login (recommended): opens a visible browser so you complete login and MFA yourself, then persists the resulting session. Requires the `[browser]` extra (`uv pip install "personal-capital-py[browser]"`). By default (`--channel auto`), it prefers an installed system Chrome or Edge browser with Playwright automation flags suppressed (falling back to Playwright's bundled Chromium only if neither is installed, which requires `playwright install chromium`), storing a separate profile per channel under `~/.personal-capital/browser-profile/<channel>`. You can also attach to an already-running Chrome/Edge instance via `--cdp-url`.

   ```powershell
   pc auth browser
   pc auth browser --channel msedge
   pc auth browser --cdp-url http://localhost:9222
   ```

2. Import a DevTools "Copy as cURL" snippet from `/dashboard/`.

   ```powershell
   pc auth import-curl --file snippet.curl --delete-source
   ```

3. Import an exported HAR file or Playwright `storageState` JSON.

   ```powershell
   pc auth import-har empower.har
   pc auth import-playwright storage.json --csrf "<window.csrf>"
   ```

4. Direct `MYERIRA` MultiAuth or legacy login using `EMPOWER_USERNAME` and `EMPOWER_PASSWORD` from `.env`.

   ```powershell
   pc auth login
   ```

## Inspecting and managing session state

```powershell
pc auth status          # Inspect cached session and circuit breaker
pc auth status --verify # Send one paced querySession check
pc auth keepalive       # Send one paced /login/keepalive heartbeat
pc auth reset-circuit   # Reset an open anti-bot circuit breaker
pc auth logout          # Delete the local cached session file
```

When running in cassette replay mode (`CassetteMode.REPLAY_ONLY` or `CassetteMode.RECORD_ONCE`), `EmpowerClient.from_cached_session()` isolates runtime mutations to an in-memory `SessionStore` so disk `session.json` is never overwritten.
