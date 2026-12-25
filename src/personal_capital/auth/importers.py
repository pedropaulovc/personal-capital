"""Session importers for Copy-as-cURL, Cookie+CSRF, HAR, Playwright state, and headed browser."""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import math
import os
import platform
import re
import shlex
import sys
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any
from urllib.parse import SplitResult, parse_qs, urlsplit

from personal_capital._typing import is_obj_list, is_str_dict
from personal_capital.circuit_breaker import CircuitBreaker
from personal_capital.enums import (
    BrowserChannel,
    ContextOwnership,
    CookieSecurity,
    EndpointSafety,
    HeaderStatus,
    UnknownRoutePolicy,
)
from personal_capital.exceptions import EmpowerAuthError, EmpowerConfigurationError, EmpowerError
from personal_capital.routes import lookup_route, normalize_rpc_path
from personal_capital.rpc import AUTHENTICATED_LEVELS, SpHeader, parse_sp_header
from personal_capital.session import (
    CLOUDFLARE_COOKIE_PREFIXES,
    DEFAULT_BROWSER_PROFILE_DIR,
    SessionState,
    is_trusted_empower_domain,
    parse_finite_int,
)
from personal_capital.telemetry import redact_text
from personal_capital.transport.curl_cffi_transport import (
    DEFAULT_API_BASE_URL,
    DEFAULT_USER_AGENT,
)
from personal_capital.transport.playwright_transport import (
    IN_PAGE_FETCH_JS,
    launch_headed_chromium_persistent_context,
)
from personal_capital.transport.protocol import CookieRecord, HttpResponse, encode_form_urlencoded

if TYPE_CHECKING:
    from pathlib import Path

_SESSION_CHECK_ENDPOINT = "/login/querySession"
# Spaced out because Empower's bot detection counts requests made while sign-in is pending.
_SESSION_CHECK_INTERVAL_S = 5.0
_SESSION_CHECK_TIMEOUT_MS = 10_000

_CSRF_JS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""window\.csrf\s*=\s*['"]([A-Za-z0-9-]+)['"]"""),
    re.compile(r"""globals\.csrf\s*=\s*['"]([A-Za-z0-9-]+)['"]"""),
    re.compile(r"""(?:["']csrf["']|\bcsrf)\s*[:=]\s*['"]([A-Za-z0-9-]{20,})['"]"""),
)

_PERSONAL_CAPITAL_BASE_URL = "https://home.personalcapital.com"
_BRACKETED_PASTE_MARKERS: tuple[str, ...] = ("\x1b[200~", "\x1b[201~")
_CURL_DATA_FLAGS: tuple[str, ...] = (
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-ascii",
    "--data-urlencode",
    "--json",
)
_CURL_COOKIE_FLAGS: tuple[str, ...] = ("-b", "--cookie")
_CURL_HEADER_FLAGS: tuple[str, ...] = ("-H", "--header")
_CURL_UA_FLAGS: tuple[str, ...] = ("-A", "--user-agent")
_CURL_IGNORED_VALUE_FLAGS: tuple[str, ...] = (
    "-e",
    "--referer",
    "-X",
    "--request",
    "-o",
    "--output",
    "-m",
    "--max-time",
    "--connect-timeout",
    "-x",
    "--proxy",
    "--resolve",
    "--connect-to",
    "-u",
    "--user",
    "-c",
    "--cookie-jar",
    "-D",
    "--dump-header",
    "-K",
    "--config",
    "-F",
    "--form",
)
_ANSI_ESCAPES: dict[str, str] = {
    "'": "'",
    '"': '"',
    "\\": "\\",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


def _safe_urlsplit(raw_url: str) -> SplitResult | None:
    try:
        return urlsplit(raw_url)
    except ValueError:
        return None


def _match_trusted_origin(host: str) -> tuple[str, str] | None:
    if not is_trusted_empower_domain(host):
        return None
    clean = host.strip().lower().lstrip(".")
    if clean == "personalcapital.com" or clean.endswith(".personalcapital.com"):
        return _PERSONAL_CAPITAL_BASE_URL, ".personalcapital.com"
    return DEFAULT_API_BASE_URL, ".empower-retirement.com"


def _derive_origin_and_cookie_domain(urls: list[str]) -> tuple[str, str]:
    if not urls:
        raise EmpowerAuthError("No target URL found in cURL/HAR request.")
    for raw_url in urls:
        normalized_url = (
            raw_url if raw_url.lower().startswith(("http://", "https://")) else f"https://{raw_url}"
        )
        parsed = _safe_urlsplit(normalized_url)
        if parsed is None:
            continue
        matched = _match_trusted_origin((parsed.hostname or "").lower())
        if matched is not None:
            return matched
    raise EmpowerAuthError(
        "cURL/HAR request URL does not target a trusted Empower or Personal Capital domain."
    )


def _derive_base_url_from_cookies(
    cookies: tuple[CookieRecord, ...],
    *,
    current_url: str = "",
) -> str:
    url_origin: str | None = None
    if current_url:
        parsed_curr = _safe_urlsplit(current_url)
        matched = (
            _match_trusted_origin((parsed_curr.hostname or "").lower())
            if parsed_curr is not None
            else None
        )
        if matched is not None:
            url_origin = matched[0]

    has_empower = False
    has_pc = False
    for rec in cookies:
        clean_dom = rec.domain.strip().lower().lstrip(".")
        if clean_dom == "empower-retirement.com" or clean_dom.endswith(".empower-retirement.com"):
            has_empower = True
        if clean_dom == "personalcapital.com" or clean_dom.endswith(".personalcapital.com"):
            has_pc = True

    if has_pc and not has_empower:
        return _PERSONAL_CAPITAL_BASE_URL
    if has_empower and not has_pc:
        return DEFAULT_API_BASE_URL
    if url_origin is not None:
        return url_origin
    return DEFAULT_API_BASE_URL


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
        if clean_name.lower().startswith(CLOUDFLARE_COOKIE_PREFIXES):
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
            if ch == "\\" and idx + 1 < length:
                if text[idx + 1] == "\n":
                    idx += 2
                    continue
                if idx + 2 < length and text[idx + 1 : idx + 3] == "\r\n":
                    idx += 3
                    continue
                out.append(ch)
                out.append(text[idx + 1])
                idx += 2
                continue
            out.append(ch)
            if ch == '"':
                in_double = False
            idx += 1
            continue
        if ch == "\\" and idx + 1 < length:
            if text[idx + 1] == "\n":
                idx += 2
                continue
            if idx + 2 < length and text[idx + 1 : idx + 3] == "\r\n":
                idx += 3
                continue
            out.append(ch)
            out.append(text[idx + 1])
            idx += 2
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


_WIN_CARET_TRIGGER_RE = re.compile(r'"|[ \t]*\r?\n')


class _CurlDialect(StrEnum):
    POSIX = "posix"
    WINDOWS_CMD = "windows_cmd"


class _HarEntryDisposition(StrEnum):
    ACCEPT = "accept"
    SKIP = "skip"


def _detect_curl_dialect(cleaned: str) -> _CurlDialect:
    in_single = False
    in_ansi_single = False
    in_double = False
    idx = 0
    length = len(cleaned)
    while idx < length:
        ch = cleaned[idx]
        if in_ansi_single:
            if ch == "\\" and idx + 1 < length:
                idx += 2
                continue
            if ch == "'":
                in_ansi_single = False
            idx += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            idx += 1
            continue
        if in_double:
            if ch == "\\" and idx + 1 < length:
                idx += 2
                continue
            if ch == '"':
                in_double = False
            idx += 1
            continue
        if ch == "\\" and idx + 1 < length:
            idx += 2
            continue
        if ch == "$" and idx + 1 < length and cleaned[idx + 1] == "'":
            in_ansi_single = True
            idx += 2
            continue
        if ch == "'":
            in_single = True
            idx += 1
            continue
        if ch == '"':
            in_double = True
            idx += 1
            continue
        if ch == "^" and _WIN_CARET_TRIGGER_RE.match(cleaned, idx + 1) is not None:
            return _CurlDialect.WINDOWS_CMD
        idx += 1
    return _CurlDialect.POSIX


def _preprocess_curl_text(cleaned: str) -> str:
    if _detect_curl_dialect(cleaned) == _CurlDialect.WINDOWS_CMD:
        collapsed = re.sub(r"\^[ \t]*\r?\n", " ", cleaned)
        return re.sub(r"\^(.)", r"\1", collapsed)
    return _normalize_posix_curl(cleaned)


def _tokenize_curl(text: str) -> list[str]:
    cleaned = text
    for marker in _BRACKETED_PASTE_MARKERS:
        cleaned = cleaned.replace(marker, "")
    cleaned = cleaned.strip().lstrip("\ufeff").strip()
    normalized = _preprocess_curl_text(cleaned)
    try:
        return shlex.split(normalized, posix=True)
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
        split_u = _safe_urlsplit(url)
        if split_u is None:
            continue
        parsed_q = parse_qs(split_u.query, keep_blank_values=False)
        values = parsed_q.get("csrf")
        if values and values[-1].strip():
            return clean_csrf_string(values[-1])
    return ""


def import_session_from_curl(curl_text: str) -> SessionState:
    """Parse a POSIX or Windows cmd 'Copy as cURL' snippet into a SessionState."""
    tokens = _tokenize_curl(curl_text)
    if not tokens or tokens[0].lower() not in ("curl", "curl.exe"):
        raise EmpowerAuthError("Snippet does not start with `curl` or `curl.exe`.")

    raw_cookie_headers: list[str] = []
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
                raw_cookie_headers.append(h_val)
            if sep and lower_name == "x-csrf" and h_val.strip():
                header_csrf = clean_csrf_string(h_val)
            if sep and lower_name == "user-agent" and h_val.strip():
                user_agent = h_val.strip()
            idx = next_idx
            continue

        cookie_val, next_idx = _consume_flag(tokens, idx, _CURL_COOKIE_FLAGS)
        if cookie_val is not None:
            raw_cookie_headers.append(cookie_val)
            idx = next_idx
            continue

        data_val, next_idx = _consume_flag(tokens, idx, _CURL_DATA_FLAGS)
        if data_val is not None:
            bodies.append(data_val)
            idx = next_idx
            continue

        ua_val, next_idx = _consume_flag(tokens, idx, _CURL_UA_FLAGS)
        if ua_val is not None:
            if ua_val.strip():
                user_agent = ua_val.strip()
            idx = next_idx
            continue

        url_val, next_idx = _consume_flag(tokens, idx, ("--url",))
        if url_val is not None:
            urls.append(url_val)
            idx = next_idx
            continue

        ignored_val, next_idx = _consume_flag(tokens, idx, _CURL_IGNORED_VALUE_FLAGS)
        if ignored_val is not None:
            idx = next_idx
            continue

        tok = tokens[idx]
        if not tok.startswith("-") and (
            tok.lower().startswith(("http://", "https://")) or "/api/" in tok.lower()
        ):
            urls.append(tok)
        idx += 1

    base_url, cookie_domain = _derive_origin_and_cookie_domain(urls)
    cookie_map: dict[str, CookieRecord] = {}
    for raw_hdr in raw_cookie_headers:
        for rec in parse_cookie_header_records(raw_hdr, default_domain=cookie_domain):
            cookie_map[rec.name] = rec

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
        base_url=base_url,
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
    try:
        raw: object = json.loads(storage_state_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EmpowerAuthError(
            f"Failed to read Playwright storage state file {storage_state_path}: {exc}"
        ) from exc
    if not is_str_dict(raw):
        raise EmpowerAuthError(f"Invalid Playwright storage state file: {storage_state_path}")
    raw_cookies = raw.get("cookies")
    if not is_obj_list(raw_cookies):
        raise EmpowerAuthError(f"No cookies array in storage state file: {storage_state_path}")

    records = _filter_playwright_cookies(raw_cookies)
    cleaned_csrf = clean_csrf_string(csrf)
    if not records or not cleaned_csrf:
        raise EmpowerAuthError(
            "Playwright storage import requires both Empower cookies and a valid csrf token."
        )

    return SessionState(
        csrf=cleaned_csrf,
        cookies=records,
        base_url=_derive_base_url_from_cookies(records),
        user_agent=user_agent,
        saved_at_epoch=time.time(),
    )


def _filter_playwright_cookies(raw_cookies: list[Any]) -> tuple[CookieRecord, ...]:
    records: list[CookieRecord] = []
    for item in raw_cookies:
        if not is_str_dict(item):
            continue
        domain_val = item.get("domain")
        clean_domain = domain_val.strip().lower() if isinstance(domain_val, str) else ""
        if not is_trusted_empower_domain(clean_domain):
            continue
        name_val = item.get("name")
        name = name_val.strip() if isinstance(name_val, str) else ""
        if not name or name.lower().startswith(CLOUDFLARE_COOKIE_PREFIXES):
            continue
        parsed_exp = parse_finite_int(item.get("expires"))
        expires_val = parsed_exp if parsed_exp is not None and parsed_exp > 0 else None
        security = (
            CookieSecurity.ANY_SCHEME if item.get("secure") is False else CookieSecurity.SECURE_ONLY
        )
        val_raw = item.get("value")
        path_raw = item.get("path")
        records.append(
            CookieRecord(
                name=name,
                value=val_raw if isinstance(val_raw, str) else "",
                domain=clean_domain,
                path=path_raw if isinstance(path_raw, str) and path_raw else "/",
                expires_epoch=expires_val,
                security=security,
            )
        )
    return tuple(records)


def _decode_har_response_text(content_obj: dict[str, Any]) -> str:
    raw_text = content_obj.get("text")
    if not isinstance(raw_text, str) or not raw_text.strip():
        return ""
    if str(content_obj.get("encoding") or "").strip().lower() != "base64":
        return raw_text.lstrip("\ufeff").strip()
    try:
        return base64.b64decode(raw_text).decode("utf-8-sig", errors="replace").strip()
    except (ValueError, binascii.Error):
        return ""


def _evaluate_har_entry(entry: dict[str, Any], api_path: str) -> _HarEntryDisposition:
    try:
        norm_path = normalize_rpc_path(api_path)
    except EmpowerConfigurationError:
        return _HarEntryDisposition.SKIP
    lower_norm = norm_path.lower()
    if lower_norm == "/login/logout" or lower_norm.startswith(("/auth/", "/credential/")):
        return _HarEntryDisposition.SKIP
    spec = lookup_route(norm_path, unknown_policy=UnknownRoutePolicy.BLOCK_UNCATALOGED)
    if spec is not None and spec.safety == EndpointSafety.AUTH_FLOW:
        return _HarEntryDisposition.SKIP

    resp = entry.get("response")
    if not is_str_dict(resp):
        return _HarEntryDisposition.ACCEPT
    status_val = parse_finite_int(resp.get("status"))
    if status_val is not None and not (200 <= status_val < 300):
        return _HarEntryDisposition.SKIP

    content_obj = resp.get("content")
    if not is_str_dict(content_obj):
        return _HarEntryDisposition.ACCEPT
    body_txt = _decode_har_response_text(content_obj)
    if not body_txt.startswith("{"):
        return _HarEntryDisposition.ACCEPT
    try:
        body_json: object = json.loads(body_txt)
    except json.JSONDecodeError:
        return _HarEntryDisposition.ACCEPT
    if not is_str_dict(body_json):
        return _HarEntryDisposition.ACCEPT
    sp_hdr = body_json.get("spHeader")
    if not is_str_dict(sp_hdr):
        return _HarEntryDisposition.ACCEPT
    parsed_hdr = parse_sp_header(sp_hdr)
    if parsed_hdr.status != HeaderStatus.SUCCESS:
        return _HarEntryDisposition.SKIP
    if parsed_hdr.auth_level != "SESSION_AUTHENTICATED":
        return _HarEntryDisposition.SKIP
    return _HarEntryDisposition.ACCEPT


def import_session_from_har(har_path: Path) -> SessionState:
    """Extract the most recent authenticated Empower `/api/` session from a browser HAR file."""
    try:
        decoded: object = json.loads(har_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EmpowerAuthError(f"Failed to read HAR file {har_path}: {exc}") from exc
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
        url_val = req.get("url")
        url = url_val if isinstance(url_val, str) else ""
        parsed = _safe_urlsplit(url)
        if (
            parsed is None
            or not is_trusted_empower_domain(parsed.hostname or "")
            or not parsed.path.startswith("/api/")
        ):
            continue
        if _evaluate_har_entry(entry, parsed.path) != _HarEntryDisposition.ACCEPT:
            continue
        state = _extract_state_from_har_request(req, url)
        if state is not None:
            return state

    raise EmpowerAuthError(
        f"No authenticated Empower /api/ request with cookies and csrf found in {har_path}."
    )


def _extract_state_from_har_request(req: dict[str, Any], url: str) -> SessionState | None:
    base_url, cookie_domain = _derive_origin_and_cookie_domain([url])
    cookies_map: dict[str, CookieRecord] = {}
    user_agent = DEFAULT_USER_AGENT
    header_csrf = ""

    headers = req.get("headers")
    if is_obj_list(headers):
        for h_item in headers:
            if not is_str_dict(h_item):
                continue
            name_raw = h_item.get("name")
            val_raw = h_item.get("value")
            name = name_raw.strip().lower() if isinstance(name_raw, str) else ""
            val = val_raw if isinstance(val_raw, str) else ""
            if name == "cookie":
                for rec in parse_cookie_header_records(val, default_domain=cookie_domain):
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
            c_name_raw = c_item.get("name")
            c_name = c_name_raw.strip() if isinstance(c_name_raw, str) else ""
            if not c_name or c_name.lower().startswith(CLOUDFLARE_COOKIE_PREFIXES):
                continue
            c_val_raw = c_item.get("value")
            cookies_map[c_name] = CookieRecord(
                name=c_name,
                value=c_val_raw if isinstance(c_val_raw, str) else "",
                domain=cookie_domain,
                path="/",
                security=CookieSecurity.SECURE_ONLY,
            )

    bodies: list[str] = []
    param_csrf = ""
    post_data = req.get("postData")
    if is_str_dict(post_data):
        text = post_data.get("text")
        if isinstance(text, str) and text:
            bodies.append(text)
        params = post_data.get("params")
        if is_obj_list(params):
            for p_item in params:
                if not is_str_dict(p_item):
                    continue
                p_name = p_item.get("name")
                p_val = p_item.get("value")
                if (
                    isinstance(p_name, str)
                    and p_name.strip().lower() == "csrf"
                    and isinstance(p_val, str)
                    and p_val.strip()
                ):
                    param_csrf = clean_csrf_string(p_val)

    csrf = _extract_csrf_from_bodies(bodies, [url]) or param_csrf or header_csrf
    if not cookies_map or not csrf:
        return None

    return SessionState(
        csrf=csrf,
        cookies=tuple(cookies_map.values()),
        base_url=base_url,
        user_agent=user_agent,
        saved_at_epoch=time.time(),
    )


def _has_dashboard_segment(raw_path: str) -> bool:
    return raw_path in ("/dashboard", "/dashboard/") or raw_path.startswith("/dashboard/")


def is_dashboard_url(url: str) -> bool:
    """Return True iff `url` is a trusted Empower or Personal Capital `/dashboard` route."""
    parsed = _safe_urlsplit(url)
    if parsed is None or not is_trusted_empower_domain(parsed.hostname or ""):
        return False
    if _has_dashboard_segment(parsed.path):
        return True
    frag_path = parsed.fragment.split("?", 1)[0]
    return _has_dashboard_segment(frag_path)


_DIAGNOSTIC_AUTH_PATHS: tuple[str, ...] = (
    "/api/auth/multiauth/noauth/authenticate",
    "/api/credential/authenticateToken",
)
_LOGIN_ROUTE_SEGMENTS: frozenset[str] = frozenset(
    {"sfd-login", "sfdlogin", "login", "redwoodmfa", "mfa", "verifycode"}
)


class _BootstrapMode(StrEnum):
    LAUNCH = "launch"
    CDP = "cdp"


@dataclass(frozen=True, slots=True)
class _BootstrapHandle:
    ctx: Any
    initial_page: Any
    context_ownership: ContextOwnership
    page_ownership: ContextOwnership
    mode: _BootstrapMode
    resolved_channel: BrowserChannel | None = None


def _path_segments(raw_path: str) -> tuple[str, ...]:
    return tuple(seg for seg in raw_path.lower().split("/") if seg)


def _is_empower_login_url(url: str) -> bool:
    parsed = _safe_urlsplit(url)
    if parsed is None or not is_trusted_empower_domain(parsed.hostname or ""):
        return False
    lower_path = parsed.path.lower()
    lower_frag = parsed.fragment.split("?", 1)[0].lower()
    if any(seg in _LOGIN_ROUTE_SEGMENTS for seg in _path_segments(lower_path)):
        return True
    if any(seg in _LOGIN_ROUTE_SEGMENTS for seg in _path_segments(lower_frag)):
        return True
    return lower_path in ("/participant", "/participant/") and not lower_frag


def _parse_json_object(body_text: str) -> dict[str, Any] | None:
    if not body_text.lstrip().startswith("{"):
        return None
    try:
        decoded: object = json.loads(body_text)
    except json.JSONDecodeError:
        return None
    return decoded if is_str_dict(decoded) else None


def _extract_auth_error_detail(decoded: dict[str, Any] | None) -> str:
    if decoded is None:
        return ""
    raw_detail = decoded.get("errorMessage") or decoded.get("message") or decoded.get("status")
    return redact_text(str(raw_detail)) if raw_detail else ""


def _build_auth_hint(mode: _BootstrapMode, resolved_channel: BrowserChannel | None) -> str:
    if mode == _BootstrapMode.CDP:
        return ""
    if resolved_channel == BrowserChannel.CHROME:
        return " Try `--channel msedge` or `--cdp-url`."
    if resolved_channel == BrowserChannel.MSEDGE:
        return " Try `--channel chrome` or `--cdp-url`."
    return " Try `--channel chrome`, `--channel msedge`, or `--cdp-url`."


def _attach_auth_response_diagnostics(
    ctx: Any,
    *,
    mode: _BootstrapMode,
    resolved_channel: BrowserChannel | None = None,
) -> None:
    on_fn = getattr(ctx, "on", None)
    if not callable(on_fn):
        return

    def _on_response(resp: Any) -> None:
        with contextlib.suppress(Exception):
            url = str(getattr(resp, "url", "") or "")
            parsed = _safe_urlsplit(url)
            if parsed is None or not is_trusted_empower_domain(parsed.hostname or ""):
                return
            if parsed.path not in _DIAGNOSTIC_AUTH_PATHS:
                return
            status = int(getattr(resp, "status", 0) or 0)
            if status < 400 and parsed.path != "/api/auth/multiauth/noauth/authenticate":
                return
            body_text = ""
            with contextlib.suppress(Exception):
                body_text = str(resp.text())
            decoded = _parse_json_object(body_text)
            if status >= 400:
                headers_raw = getattr(resp, "headers", None)
                headers: dict[str, str] = (
                    {k.lower(): str(v) for k, v in headers_raw.items()}
                    if is_str_dict(headers_raw)
                    else {}
                )
                cf_mitigated = headers.get("cf-mitigated", "")
                cf_ray = headers.get("cf-ray", "")
                detail = _extract_auth_error_detail(decoded)
                detail_suffix = f", detail={detail!r}" if detail else ""
                hint = (
                    _build_auth_hint(mode, resolved_channel)
                    if status in (403, 429) or cf_mitigated
                    else ""
                )
                sys.stderr.write(
                    f"Warning: Empower auth {parsed.path} returned HTTP {status} "
                    f"(cf-mitigated={cf_mitigated!r}, cf-ray={cf_ray!r}{detail_suffix}).{hint}\n"
                )
                return
            if decoded is None or decoded.get("success") is True:
                return
            detail = _extract_auth_error_detail(decoded) or "rejected"
            sys.stderr.write(f"Warning: Empower auth {parsed.path} rejected sign-in ({detail}).\n")

    with contextlib.suppress(Exception):
        on_fn("response", _on_response)


def _find_reusable_cdp_context_and_page(contexts: list[Any]) -> tuple[Any, Any] | None:
    for ctx in contexts:
        for cand in list(ctx.pages):
            if is_dashboard_url(str(getattr(cand, "url", "") or "")):
                return ctx, cand
    for ctx in contexts:
        for cand in list(ctx.pages):
            if _is_empower_login_url(str(getattr(cand, "url", "") or "")):
                return ctx, cand
    return None


def _validate_cdp_url(cdp_url: str) -> str:
    clean = cdp_url.strip()
    parsed = _safe_urlsplit(clean)
    if (
        not clean
        or parsed is None
        or parsed.scheme.lower() not in ("http", "https", "ws", "wss")
        or not parsed.hostname
    ):
        raise EmpowerConfigurationError(
            f"Invalid cdp_url {cdp_url!r}; expected an http(s):// or ws(s):// CDP endpoint."
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise EmpowerConfigurationError(
            f"Invalid port in cdp_url {cdp_url!r}; expected an http(s):// or ws(s):// CDP endpoint."
        ) from exc
    if port is not None and port <= 0:
        raise EmpowerConfigurationError(
            f"Invalid port {port} in cdp_url {cdp_url!r}; expected a positive TCP port."
        )
    return clean


def _prepare_profile_dir(target: Path) -> Path:
    resolved = target.expanduser()
    resolved.mkdir(mode=0o700, parents=True, exist_ok=True)
    if platform.system() != "Windows":
        os.chmod(resolved, 0o700)
    return resolved


def _open_cdp_bootstrap(
    pw: Any,
    stack: contextlib.ExitStack,
    *,
    clean_cdp_url: str,
    login_url: str,
) -> _BootstrapHandle:
    browser: Any = pw.chromium.connect_over_cdp(clean_cdp_url)
    existing_contexts: list[Any] = list(browser.contexts)
    reused = _find_reusable_cdp_context_and_page(existing_contexts)
    if reused is not None:
        ctx, page = reused
        _attach_auth_response_diagnostics(ctx, mode=_BootstrapMode.CDP)
        with contextlib.suppress(Exception):
            page.bring_to_front()
        parsed_reused = _safe_urlsplit(str(getattr(page, "url", "") or ""))
        reused_label = (
            f"{parsed_reused.hostname}{parsed_reused.path}"
            if parsed_reused is not None and parsed_reused.hostname
            else "existing Empower tab"
        )
        sys.stderr.write(f"Attached to existing browser tab via CDP ({reused_label}).\n")
        return _BootstrapHandle(
            ctx=ctx,
            initial_page=page,
            context_ownership=ContextOwnership.BORROWED,
            page_ownership=ContextOwnership.BORROWED,
            mode=_BootstrapMode.CDP,
        )

    if existing_contexts:
        ctx = existing_contexts[0]
        ctx_ownership = ContextOwnership.BORROWED
    else:
        ctx = browser.new_context(no_viewport=True)
        ctx_ownership = ContextOwnership.OWNED
        stack.callback(_suppress_close, ctx.close)

    _attach_auth_response_diagnostics(ctx, mode=_BootstrapMode.CDP)
    initial_page = ctx.new_page()
    if ctx_ownership == ContextOwnership.BORROWED:
        stack.callback(_suppress_close, initial_page.close)
    initial_page.goto(login_url, wait_until="domcontentloaded")
    return _BootstrapHandle(
        ctx=ctx,
        initial_page=initial_page,
        context_ownership=ctx_ownership,
        page_ownership=ContextOwnership.OWNED,
        mode=_BootstrapMode.CDP,
    )


def _open_launched_bootstrap(
    pw: Any,
    stack: contextlib.ExitStack,
    *,
    profile_dir: Path | None,
    channel: BrowserChannel,
    login_url: str,
) -> _BootstrapHandle:
    created_default_dirs: list[Path] = []
    if profile_dir is not None:
        prepared_explicit = _prepare_profile_dir(profile_dir)
        dir_arg: Path | Any = prepared_explicit
    else:
        base_profile_root = _prepare_profile_dir(DEFAULT_BROWSER_PROFILE_DIR)

        def _dir_for_channel(resolved: BrowserChannel) -> Path:
            candidate_dir = base_profile_root / resolved.value
            if not candidate_dir.exists():
                created_default_dirs.append(candidate_dir)
            return _prepare_profile_dir(candidate_dir)

        dir_arg = _dir_for_channel

    resolved_channel: BrowserChannel | None = None
    try:
        ctx, resolved_channel = launch_headed_chromium_persistent_context(
            pw.chromium,
            user_data_dir=dir_arg,
            channel=channel,
        )
    finally:
        active_dir = (
            DEFAULT_BROWSER_PROFILE_DIR.expanduser() / resolved_channel.value
            if resolved_channel is not None
            else None
        )
        for created_dir in created_default_dirs:
            if created_dir != active_dir:
                with contextlib.suppress(OSError):
                    created_dir.rmdir()

    stack.callback(_suppress_close, ctx.close)
    _attach_auth_response_diagnostics(
        ctx,
        mode=_BootstrapMode.LAUNCH,
        resolved_channel=resolved_channel,
    )
    pages: list[Any] = list(ctx.pages)
    initial_page = pages[0] if pages else ctx.new_page()
    initial_page.goto(login_url, wait_until="domcontentloaded")
    return _BootstrapHandle(
        ctx=ctx,
        initial_page=initial_page,
        context_ownership=ContextOwnership.OWNED,
        page_ownership=ContextOwnership.OWNED,
        mode=_BootstrapMode.LAUNCH,
        resolved_channel=resolved_channel,
    )


def _is_page_closed(page: Any) -> bool:
    is_closed_fn = getattr(page, "is_closed", None)
    return bool(is_closed_fn()) if callable(is_closed_fn) else False


def _is_cdp_tab_abandoned(handle: _BootstrapHandle, live_pages: list[Any]) -> bool:
    if handle.mode != _BootstrapMode.CDP or handle.context_ownership != ContextOwnership.BORROWED:
        return False
    if not _is_page_closed(handle.initial_page) and handle.initial_page in live_pages:
        return False
    return not any(
        pg is not handle.initial_page
        and not _is_page_closed(pg)
        and (
            is_dashboard_url(str(getattr(pg, "url", "") or ""))
            or _is_empower_login_url(str(getattr(pg, "url", "") or ""))
        )
        for pg in live_pages
    )


def _read_page_csrf(page: Any) -> str:
    with contextlib.suppress(Exception):
        evaluated: Any = page.evaluate(
            "() => (typeof window.csrf === 'string' && window.csrf) || "
            "(window.globals && typeof window.globals.csrf === 'string' "
            "&& window.globals.csrf) || ''"
        )
        csrf = str(evaluated or "").strip()
        return csrf or extract_csrf_from_html(str(page.content())) or ""
    return ""


def _query_session_in_page(
    ctx: Any,
    page: Any,
    *,
    csrf: str,
    base_url: str,
    breaker: CircuitBreaker,
) -> SpHeader | None:
    """Ask Empower from inside the page whether its session is signed in.

    Returns None when the page navigated away or could not read an RPC envelope. Trips `breaker`
    and raises when Empower blocks the request.
    """
    url = f"{base_url}/api{_SESSION_CHECK_ENDPOINT}"
    request_ids: set[str] = set()
    replies: list[HttpResponse] = []

    def _on_request(event: dict[str, Any]) -> None:
        if event["request"]["url"] == url:
            request_ids.add(event["requestId"])

    def _on_reply(event: dict[str, Any]) -> None:
        if event["requestId"] in request_ids:
            replies.append(HttpResponse(event["statusCode"], event["headers"], text="", url=url))

    # The API is on another origin and a block page has no CORS headers, so `fetch` and
    # Playwright's own events report only a network error. This CDP event has the real status.
    result: Any = None
    with contextlib.suppress(Exception):
        cdp: Any = ctx.new_cdp_session(page)
        try:
            cdp.on("Network.requestWillBeSent", _on_request)
            cdp.on("Network.responseReceivedExtraInfo", _on_reply)
            cdp.send("Network.enable")
            result = page.evaluate(
                IN_PAGE_FETCH_JS,
                {
                    "url": url,
                    "method": "POST",
                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                    "body": encode_form_urlencoded(
                        {"csrf": csrf, "apiClient": "WEB", "lastServerChangeId": "-1"}
                    ),
                    "credentialsMode": "include",
                    "timeoutMs": _SESSION_CHECK_TIMEOUT_MS,
                },
            )
        finally:
            cdp.detach()

    for reply in replies:
        breaker.inspect_html_response(_SESSION_CHECK_ENDPOINT, reply)
    if result is None:
        return None
    decoded = _parse_json_object(str(result["text"]))
    raw_header = decoded.get("spHeader") if decoded is not None else None
    return parse_sp_header(raw_header) if is_str_dict(raw_header) else None


def bootstrap_session_via_headed_playwright(
    *,
    profile_dir: Path | None = None,
    login_url: str = "https://ira.empower-retirement.com/participant/#/sfd-login?accu=MYERIRA",
    timeout_seconds: float = 300.0,
    channel: BrowserChannel | str | None = None,
    cdp_url: str | None = None,
    circuit_breaker: CircuitBreaker | None = None,
) -> SessionState:
    """Open a headed browser (or attach via CDP), wait for sign-in, and capture the session.

    `/dashboard` serves a CSRF token before sign-in completes, so the session is captured only
    after Empower reports it as authenticated. A blocked check trips `circuit_breaker` and stops.
    """
    import importlib

    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise EmpowerAuthError("timeout_seconds must be a positive finite number.")

    if cdp_url is not None and (profile_dir is not None or channel is not None):
        raise EmpowerConfigurationError(
            "cdp_url cannot be combined with explicit profile_dir or channel."
        )

    clean_cdp_url = _validate_cdp_url(cdp_url) if cdp_url is not None else None
    try:
        resolved_requested_channel = (
            BrowserChannel(channel) if channel is not None else BrowserChannel.AUTO
        )
    except ValueError as exc:
        valid = ", ".join(c.value for c in BrowserChannel)
        raise EmpowerConfigurationError(
            f"Invalid browser channel {channel!r}; expected one of: {valid}."
        ) from exc

    try:
        sync_api: Any = importlib.import_module("playwright.sync_api")
    except ImportError as exc:
        raise EmpowerAuthError(
            "Playwright is not installed. Run `uv sync --extra browser` or use cURL import."
        ) from exc

    with contextlib.ExitStack() as stack:
        try:
            pw: Any = sync_api.sync_playwright().start()
            stack.callback(_suppress_close, pw.stop)

            handle = (
                _open_cdp_bootstrap(pw, stack, clean_cdp_url=clean_cdp_url, login_url=login_url)
                if clean_cdp_url is not None
                else _open_launched_bootstrap(
                    pw,
                    stack,
                    profile_dir=profile_dir,
                    channel=resolved_requested_channel,
                    login_url=login_url,
                )
            )

            breaker = circuit_breaker or CircuitBreaker()
            deadline = time.monotonic() + timeout_seconds
            next_check = 0.0
            last_reply = ""
            rotated_csrf: dict[str, str] = {}
            signed_in: SpHeader | None = None
            csrf = ""
            final_url = ""
            matched_page: Any = None
            while time.monotonic() < deadline:
                live_pages: list[Any] = list(handle.ctx.pages)
                if not live_pages:
                    raise EmpowerAuthError("Browser window was closed before login completed.")
                if _is_cdp_tab_abandoned(handle, live_pages):
                    raise EmpowerAuthError("Browser login tab was closed before login completed.")
                check_due = time.monotonic() >= next_check
                for cand_page in live_pages if check_due else ():
                    current_url = str(getattr(cand_page, "url", "") or "")
                    if not is_dashboard_url(current_url):
                        continue
                    page_csrf = _read_page_csrf(cand_page)
                    if not page_csrf:
                        continue
                    csrf = rotated_csrf.get(page_csrf, page_csrf)
                    next_check = time.monotonic() + _SESSION_CHECK_INTERVAL_S
                    header = _query_session_in_page(
                        handle.ctx,
                        cand_page,
                        breaker=breaker,
                        csrf=csrf,
                        base_url=_derive_base_url_from_cookies(
                            _filter_playwright_cookies(list(handle.ctx.cookies())),
                            current_url=current_url,
                        ),
                    )
                    if header is None:
                        continue
                    rotated_csrf[page_csrf] = header.csrf or csrf
                    last_reply = f"{header.status.value}, authLevel={header.auth_level or 'NONE'}"
                    if (
                        header.status == HeaderStatus.SUCCESS
                        and header.auth_level in AUTHENTICATED_LEVELS
                    ):
                        signed_in = header
                        final_url = current_url
                        matched_page = cand_page
                        break
                if signed_in is not None:
                    break
                wait_s = min(1.0, max(0.0, deadline - time.monotonic()))
                if wait_s > 0.0:
                    try:
                        live_pages[-1].wait_for_timeout(int(wait_s * 1000))
                    except Exception:
                        time.sleep(wait_s)

            if signed_in is None:
                reply_note = f" (last reply: {last_reply})" if last_reply else ""
                raise EmpowerAuthError(
                    f"Timed out waiting for Empower to confirm the browser sign-in{reply_note}. "
                    "No session was saved."
                )

            ua = DEFAULT_USER_AGENT
            target_ua_page = matched_page if matched_page is not None else handle.initial_page
            with contextlib.suppress(Exception):
                eval_ua = target_ua_page.evaluate("() => navigator.userAgent")
                if isinstance(eval_ua, str) and eval_ua.strip():
                    ua = eval_ua.strip()

            raw_cookies: list[Any] = list(handle.ctx.cookies())
            records = _filter_playwright_cookies(raw_cookies)
            if not records:
                raise EmpowerAuthError("No Empower session cookies captured from headed browser.")

            return SessionState(
                csrf=signed_in.csrf or csrf,
                cookies=records,
                base_url=_derive_base_url_from_cookies(records, current_url=final_url),
                user_agent=ua,
                username_hint=signed_in.username or "",
                saved_at_epoch=time.time(),
            )
        except EmpowerError:
            raise
        except Exception as exc:
            raise EmpowerAuthError(f"Headed Playwright session bootstrap failed: {exc}") from exc


def _suppress_close(fn: Any) -> None:
    with contextlib.suppress(Exception):
        fn()
