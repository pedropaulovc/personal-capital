"""Session importers for Copy-as-cURL, Cookie+CSRF, HAR, Playwright state, and headed browser."""

from __future__ import annotations

import json
import re
import shlex
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

from personal_capital._typing import is_obj_list, is_str_dict
from personal_capital.enums import CookieSecurity
from personal_capital.exceptions import EmpowerAuthError
from personal_capital.session import (
    DEFAULT_BROWSER_PROFILE_DIR,
    SessionState,
    generate_device_fingerprint,
)
from personal_capital.transport.curl_cffi_transport import (
    DEFAULT_API_BASE_URL,
    DEFAULT_USER_AGENT,
)
from personal_capital.transport.protocol import CookieRecord

if TYPE_CHECKING:
    from pathlib import Path

_CSRF_JS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""window\.csrf\s*=\s*['"]([A-Za-z0-9-]+)['"]"""),
    re.compile(r"""globals\.csrf\s*=\s*['"]([A-Za-z0-9-]+)['"]"""),
    re.compile(r"""\bcsrf\s*[:=]\s*['"]([a-f0-9-]{20,})['"]"""),
)

_CLOUDFLARE_FILTER_PREFIXES: tuple[str, ...] = ("cf_", "__cf", "_cf")
_BRACKETED_PASTE_MARKERS: tuple[str, ...] = ("\x1b[200~", "\x1b[201~")
_CURL_DATA_FLAGS: tuple[str, ...] = (
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-ascii",
    "--data-urlencode",
)
_CURL_COOKIE_FLAGS: tuple[str, ...] = ("-b", "--cookie")
_CURL_HEADER_FLAGS: tuple[str, ...] = ("-H", "--header")
_ANSI_ESCAPES: dict[str, str] = {
    "'": "'",
    '"': '"',
    "\\": "\\",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


def extract_csrf_from_html(html: str) -> str | None:
    """Extract active CSRF token embedded in Empower landing or dashboard HTML."""
    for pattern in _CSRF_JS_PATTERNS:
        match = pattern.search(html)
        if match:
            return match.group(1)
    return None


def parse_cookie_header_records(
    cookie_header: str,
    *,
    default_domain: str = ".empower-retirement.com",
) -> tuple[CookieRecord, ...]:
    """Parse a raw Cookie request header into RFC6265 CookieRecord objects."""
    text = cookie_header.strip()
    if text.lower().startswith("cookie:"):
        text = text[len("cookie:") :].strip()

    records: dict[str, CookieRecord] = {}
    for part in text.split(";"):
        name, sep, value = part.strip().partition("=")
        clean_name = name.strip()
        if not sep or not clean_name:
            continue
        if clean_name.lower().startswith(_CLOUDFLARE_FILTER_PREFIXES):
            continue
        records[clean_name] = CookieRecord(
            name=clean_name,
            value=value.strip(),
            domain=default_domain,
            path="/",
            security=CookieSecurity.SECURE_ONLY,
        )
    return tuple(records.values())


def clean_csrf_string(raw: str) -> str:
    """Normalize a user-provided or form-extracted CSRF value."""
    cleaned = raw.strip().strip("'\"")
    for prefix in ("csrf=", "csrf:", "x-csrf:"):
        if cleaned.lower().startswith(prefix):
            cleaned = cleaned[len(prefix) :].strip().strip("'\"")
    return cleaned


def _decode_ansi_c_quoted(text: str, start: int) -> tuple[str, int]:
    buf: list[str] = []
    idx = start
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == "'":
            return "".join(buf), idx + 1
        if ch == "\\" and idx + 1 < length:
            nxt = text[idx + 1]
            if nxt in _ANSI_ESCAPES:
                buf.append(_ANSI_ESCAPES[nxt])
                idx += 2
                continue
            if nxt == "x" and idx + 3 < length:
                hex_part = text[idx + 2 : idx + 4]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    buf.append(chr(int(hex_part, 16)))
                    idx += 4
                    continue
            buf.append(nxt)
            idx += 2
            continue
        buf.append(ch)
        idx += 1
    raise EmpowerAuthError("Unterminated $'...' string in cURL snippet.")


def _normalize_posix_curl(text: str) -> str:
    out: list[str] = []
    idx = 0
    length = len(text)
    in_single = False
    in_double = False
    while idx < length:
        ch = text[idx]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            idx += 1
            continue
        if in_double:
            if ch == "\\" and idx + 1 < length and text[idx + 1] == "\n":
                idx += 2
                continue
            if ch == "\\" and idx + 2 < length and text[idx + 1 : idx + 3] == "\r\n":
                idx += 3
                continue
            out.append(ch)
            if ch == '"':
                in_double = False
            idx += 1
            continue
        if ch == "\\" and idx + 1 < length and text[idx + 1] == "\n":
            idx += 2
            continue
        if ch == "\\" and idx + 2 < length and text[idx + 1 : idx + 3] == "\r\n":
            idx += 3
            continue
        if ch == "$" and idx + 1 < length and text[idx + 1] == "'":
            decoded, idx = _decode_ansi_c_quoted(text, idx + 2)
            escaped = decoded.replace("'", "'\"'\"'")
            out.append(f"'{escaped}'")
            continue
        if ch == "'":
            in_single = True
        if ch == '"':
            in_double = True
        out.append(ch)
        idx += 1
    return "".join(out)


def _tokenize_curl(text: str) -> list[str]:
    cleaned = text
    for marker in _BRACKETED_PASTE_MARKERS:
        cleaned = cleaned.replace(marker, "")
    cleaned = cleaned.strip()

    if re.search(r"\^[ \t]*\r?\n", cleaned) or re.match(r'(?i)^curl(?:\.exe)?\s+\^"', cleaned):
        cleaned = re.sub(r"\^[ \t]*\r?\n", " ", cleaned)
        cleaned = re.sub(r"\^(.)", r"\1", cleaned)
    else:
        cleaned = _normalize_posix_curl(cleaned)

    try:
        return shlex.split(cleaned, posix=True)
    except ValueError as exc:
        raise EmpowerAuthError(f"Failed to parse cURL command: {exc}") from exc


def _consume_flag(tokens: list[str], idx: int, flags: tuple[str, ...]) -> tuple[str | None, int]:
    tok = tokens[idx]
    for flag in flags:
        if tok == flag:
            val = tokens[idx + 1] if idx + 1 < len(tokens) else ""
            return val, idx + 2
        if flag.startswith("--") and tok.startswith(flag + "="):
            return tok[len(flag) + 1 :], idx + 1
        if len(flag) == 2 and flag.startswith("-") and tok.startswith(flag) and len(tok) > 2:
            return tok[2:], idx + 1
    return None, idx


def _extract_csrf_from_bodies(bodies: list[str], urls: list[str]) -> str:
    form_chunks: list[str] = []
    for chunk in bodies:
        stripped = chunk.strip()
        if stripped.startswith("{"):
            try:
                decoded: object = json.loads(stripped)
            except json.JSONDecodeError:
                decoded = None
            if is_str_dict(decoded):
                csrf_val = decoded.get("csrf")
                if isinstance(csrf_val, str) and csrf_val.strip():
                    return clean_csrf_string(csrf_val)
            continue
        form_chunks.append(chunk)

    if form_chunks:
        parsed = parse_qs("&".join(form_chunks), keep_blank_values=False)
        for key in ("csrf", "CSRF"):
            values = parsed.get(key)
            if values and values[-1].strip():
                return clean_csrf_string(values[-1])

    for url in urls:
        parsed_q = parse_qs(urlparse(url).query, keep_blank_values=False)
        values = parsed_q.get("csrf")
        if values and values[-1].strip():
            return clean_csrf_string(values[-1])
    return ""


def import_session_from_curl(curl_text: str) -> SessionState:
    """Parse a POSIX or Windows cmd 'Copy as cURL' snippet into a SessionState."""
    tokens = _tokenize_curl(curl_text)
    if not tokens or tokens[0].lower() not in ("curl", "curl.exe"):
        raise EmpowerAuthError("Snippet does not start with `curl` or `curl.exe`.")

    cookie_map: dict[str, CookieRecord] = {}
    header_csrf = ""
    user_agent = DEFAULT_USER_AGENT
    bodies: list[str] = []
    urls: list[str] = []

    idx = 1
    while idx < len(tokens):
        header_val, next_idx = _consume_flag(tokens, idx, _CURL_HEADER_FLAGS)
        if header_val is not None:
            h_name, sep, h_val = header_val.partition(":")
            lower_name = h_name.strip().lower()
            if sep and lower_name == "cookie":
                for rec in parse_cookie_header_records(h_val):
                    cookie_map[rec.name] = rec
            if sep and lower_name == "x-csrf" and h_val.strip():
                header_csrf = clean_csrf_string(h_val)
            if sep and lower_name == "user-agent" and h_val.strip():
                user_agent = h_val.strip()
            idx = next_idx
            continue

        cookie_val, next_idx = _consume_flag(tokens, idx, _CURL_COOKIE_FLAGS)
        if cookie_val is not None:
            for rec in parse_cookie_header_records(cookie_val):
                cookie_map[rec.name] = rec
            idx = next_idx
            continue

        data_val, next_idx = _consume_flag(tokens, idx, _CURL_DATA_FLAGS)
        if data_val is not None:
            bodies.append(data_val)
            idx = next_idx
            continue

        url_val, next_idx = _consume_flag(tokens, idx, ("--url",))
        if url_val is not None:
            urls.append(url_val)
            idx = next_idx
            continue

        tok = tokens[idx]
        if tok.startswith(("http://", "https://")):
            urls.append(tok)
        idx += 1

    if not cookie_map:
        raise EmpowerAuthError(
            "No Empower session cookies found in cURL snippet. Copy an authenticated /api/ POST."
        )

    csrf = _extract_csrf_from_bodies(bodies, urls) or header_csrf
    if not csrf:
        raise EmpowerAuthError(
            "No csrf token found in cURL snippet. Copy a POST /api/ request (e.g. getAccounts2)."
        )

    return SessionState(
        csrf=csrf,
        cookies=tuple(cookie_map.values()),
        device_fingerprint=generate_device_fingerprint(),
        base_url=DEFAULT_API_BASE_URL,
        user_agent=user_agent,
        saved_at_epoch=time.time(),
    )


def import_session_from_playwright_storage(
    storage_state_path: Path,
    *,
    csrf: str,
    user_agent: str = DEFAULT_USER_AGENT,
) -> SessionState:
    """Build a SessionState from Playwright storageState JSON (`playwright-cli state-save`)."""
    raw: object = json.loads(storage_state_path.read_text(encoding="utf-8"))
    if not is_str_dict(raw):
        raise EmpowerAuthError(f"Invalid Playwright storage state file: {storage_state_path}")
    raw_cookies = raw.get("cookies")
    if not is_obj_list(raw_cookies):
        raise EmpowerAuthError(f"No cookies array in storage state file: {storage_state_path}")

    records: list[CookieRecord] = []
    for item in raw_cookies:
        if not is_str_dict(item):
            continue
        domain = str(item.get("domain", ""))
        if "empower" not in domain and "personalcapital" not in domain:
            continue
        name = str(item.get("name", "")).strip()
        if not name or name.lower().startswith(_CLOUDFLARE_FILTER_PREFIXES):
            continue
        expires_raw = item.get("expires")
        expires_val = (
            int(expires_raw) if isinstance(expires_raw, (int, float)) and expires_raw > 0 else None
        )
        security = (
            CookieSecurity.SECURE_ONLY if item.get("secure", True) else CookieSecurity.ANY_SCHEME
        )
        records.append(
            CookieRecord(
                name=name,
                value=str(item.get("value", "")),
                domain=domain,
                path=str(item.get("path", "/")),
                expires_epoch=expires_val,
                security=security,
            )
        )

    cleaned_csrf = clean_csrf_string(csrf)
    if not records or not cleaned_csrf:
        raise EmpowerAuthError(
            "Playwright storage import requires both Empower cookies and a valid csrf token."
        )

    return SessionState(
        csrf=cleaned_csrf,
        cookies=tuple(records),
        device_fingerprint=generate_device_fingerprint(),
        base_url=DEFAULT_API_BASE_URL,
        user_agent=user_agent,
        saved_at_epoch=time.time(),
    )


def import_session_from_har(har_path: Path) -> SessionState:
    """Extract the most recent authenticated Empower `/api/` session from a browser HAR file."""
    decoded: object = json.loads(har_path.read_text(encoding="utf-8"))
    if not is_str_dict(decoded):
        raise EmpowerAuthError(f"Malformed HAR JSON in {har_path}")
    log_obj = decoded.get("log")
    if not is_str_dict(log_obj):
        raise EmpowerAuthError(f"Missing 'log' object in HAR {har_path}")
    entries = log_obj.get("entries")
    if not is_obj_list(entries):
        raise EmpowerAuthError(f"Missing 'entries' list in HAR {har_path}")

    for entry in reversed(entries):
        if not is_str_dict(entry):
            continue
        req = entry.get("request")
        if not is_str_dict(req):
            continue
        url = str(req.get("url", ""))
        if "empower-retirement.com/api/" not in url and "personalcapital.com/api/" not in url:
            continue
        state = _extract_state_from_har_request(req, url)
        if state is not None:
            return state

    raise EmpowerAuthError(
        f"No authenticated Empower /api/ request with cookies and csrf found in {har_path}."
    )


def _extract_state_from_har_request(req: dict[str, Any], url: str) -> SessionState | None:
    cookies_map: dict[str, CookieRecord] = {}
    user_agent = DEFAULT_USER_AGENT
    header_csrf = ""

    headers = req.get("headers")
    if is_obj_list(headers):
        for h_item in headers:
            if not is_str_dict(h_item):
                continue
            name = str(h_item.get("name", "")).strip().lower()
            val = str(h_item.get("value", ""))
            if name == "cookie":
                for rec in parse_cookie_header_records(val):
                    cookies_map[rec.name] = rec
            if name == "x-csrf" and val.strip():
                header_csrf = clean_csrf_string(val)
            if name == "user-agent" and val.strip():
                user_agent = val.strip()

    har_cookies = req.get("cookies")
    if is_obj_list(har_cookies):
        for c_item in har_cookies:
            if not is_str_dict(c_item):
                continue
            c_name = str(c_item.get("name", "")).strip()
            if not c_name or c_name.lower().startswith(_CLOUDFLARE_FILTER_PREFIXES):
                continue
            cookies_map[c_name] = CookieRecord(
                name=c_name,
                value=str(c_item.get("value", "")),
                domain=".empower-retirement.com",
                path="/",
                security=CookieSecurity.SECURE_ONLY,
            )

    bodies: list[str] = []
    post_data = req.get("postData")
    if is_str_dict(post_data):
        text = post_data.get("text")
        if isinstance(text, str) and text:
            bodies.append(text)

    csrf = _extract_csrf_from_bodies(bodies, [url]) or header_csrf
    if not cookies_map or not csrf:
        return None

    return SessionState(
        csrf=csrf,
        cookies=tuple(cookies_map.values()),
        device_fingerprint=generate_device_fingerprint(),
        base_url=DEFAULT_API_BASE_URL,
        user_agent=user_agent,
        saved_at_epoch=time.time(),
    )


def bootstrap_session_via_headed_playwright(
    *,
    profile_dir: Path = DEFAULT_BROWSER_PROFILE_DIR,
    login_url: str = "https://ira.empower-retirement.com/participant/#/sfd-login?accu=MYERIRA",
    timeout_seconds: float = 300.0,
) -> SessionState:
    """Open a persistent headed browser, wait for the user to reach /dashboard, and capture auth."""
    import importlib

    try:
        sync_api: Any = importlib.import_module("playwright.sync_api")
    except ImportError as exc:
        raise EmpowerAuthError(
            "Playwright is not installed. Run `uv sync --extra browser` or use cURL import."
        ) from exc

    profile_dir.mkdir(parents=True, exist_ok=True)
    pw: Any = sync_api.sync_playwright().start()
    ctx: Any = None
    try:
        ctx = pw.chromium.launch_persistent_context(
            user_data_dir=str(profile_dir),
            headless=False,
        )
        pages: list[Any] = list(ctx.pages)
        page: Any = pages[0] if pages else ctx.new_page()
        page.goto(login_url, wait_until="domcontentloaded")

        deadline = time.monotonic() + timeout_seconds
        csrf = ""
        while time.monotonic() < deadline:
            current_url = str(page.url)
            if "/dashboard" in current_url:
                evaluated: Any = page.evaluate(
                    "() => (typeof window.csrf === 'string' && window.csrf) || ''"
                )
                csrf = str(evaluated or "").strip()
                if not csrf:
                    csrf = extract_csrf_from_html(str(page.content())) or ""
                if csrf:
                    break
            time.sleep(1.0)

        if not csrf:
            raise EmpowerAuthError(
                "Timed out waiting for interactive login on /dashboard with active window.csrf."
            )

        ua = str(page.evaluate("() => navigator.userAgent") or DEFAULT_USER_AGENT)
        raw_cookies: list[dict[str, Any]] = list(ctx.cookies())
        records: list[CookieRecord] = []
        for item in raw_cookies:
            domain = str(item.get("domain", ""))
            if "empower" not in domain and "personalcapital" not in domain:
                continue
            name = str(item.get("name", "")).strip()
            if not name or name.lower().startswith(_CLOUDFLARE_FILTER_PREFIXES):
                continue
            exp_raw = item.get("expires")
            exp_val = int(exp_raw) if isinstance(exp_raw, (int, float)) and exp_raw > 0 else None
            sec = (
                CookieSecurity.SECURE_ONLY
                if item.get("secure", True)
                else CookieSecurity.ANY_SCHEME
            )
            records.append(
                CookieRecord(
                    name=name,
                    value=str(item.get("value", "")),
                    domain=domain,
                    path=str(item.get("path", "/")),
                    expires_epoch=exp_val,
                    security=sec,
                )
            )
        return SessionState(
            csrf=csrf,
            cookies=tuple(records),
            device_fingerprint=generate_device_fingerprint(),
            base_url=DEFAULT_API_BASE_URL,
            user_agent=ua,
            saved_at_epoch=time.time(),
        )
    finally:
        if ctx is not None:
            ctx.close()
        pw.stop()
