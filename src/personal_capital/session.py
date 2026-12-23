"""Atomic owner-only (0600) session persistence with RFC6265 cookie fidelity.

Stores:
- RFC6265 cookies (name, value, domain, path, expires_epoch, security) — eliminating
  stale domain-less cookie shadowing across logins.
- Active CSRF token and monotonic lastServerChangeId.
- Stable per-install 32-hex device_fingerprint (never a shared public constant).
- Negotiated base_url and user_agent.
"""

from __future__ import annotations

import json
import math
import os
import platform
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from personal_capital._typing import is_obj_list, is_str_dict
from personal_capital.circuit_breaker import write_private_atomic
from personal_capital.enums import CookieSecurity, SessionPersistence, SessionRefreshStatus
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.transport.curl_cffi_transport import (
    DEFAULT_API_BASE_URL,
    DEFAULT_USER_AGENT,
)
from personal_capital.transport.protocol import CookieRecord, HttpTransport

if TYPE_CHECKING:
    from collections.abc import Iterable

SESSION_SCHEMA_VERSION = 1
DEFAULT_STATE_DIR = Path.home() / ".personal-capital"
DEFAULT_SESSION_PATH = DEFAULT_STATE_DIR / "session.json"
DEFAULT_CIRCUIT_PATH = DEFAULT_STATE_DIR / "circuit_breaker.json"
DEFAULT_BROWSER_PROFILE_DIR = DEFAULT_STATE_DIR / "browser-profile"

ALLOWED_BASE_URLS: frozenset[str] = frozenset(
    {
        "https://pc-api.empower-retirement.com",
        "https://home.personalcapital.com",
    }
)

CLOUDFLARE_COOKIE_PREFIXES: tuple[str, ...] = ("cf_", "__cf", "_cf")
_TRUSTED_COOKIE_DOMAINS: tuple[str, ...] = ("empower-retirement.com", "personalcapital.com")
_VALID_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def is_trusted_empower_domain(domain_or_host: str) -> bool:
    """Return True iff `domain_or_host` is a valid DNS host under Empower or Personal Capital."""
    clean = domain_or_host.strip().lower()
    if clean.startswith("."):
        clean = clean[1:]
    if not clean or not _VALID_HOSTNAME_RE.fullmatch(clean):
        return False
    return any(clean == root or clean.endswith("." + root) for root in _TRUSTED_COOKIE_DOMAINS)


def default_cookie_domain_for_base_url(base_url: str) -> str:
    """Return default RFC6265 cookie domain matching `base_url`."""
    if base_url.rstrip("/").lower() == "https://home.personalcapital.com":
        return ".personalcapital.com"
    return ".empower-retirement.com"


def sanitize_session_cookies(
    cookies: Iterable[CookieRecord],
    *,
    default_domain: str = ".empower-retirement.com",
) -> tuple[CookieRecord, ...]:
    """Filter Cloudflare and untrusted third-party cookies and normalize domains."""
    sanitized: list[CookieRecord] = []
    for c in cookies:
        clean_name = c.name.strip()
        if not clean_name or clean_name.lower().startswith(CLOUDFLARE_COOKIE_PREFIXES):
            continue
        clean_dom = c.domain.strip().lower() or default_domain
        if not is_trusted_empower_domain(clean_dom):
            continue
        norm_exp = c.expires_epoch if c.expires_epoch is not None and c.expires_epoch > 0 else None
        sanitized.append(
            CookieRecord(
                name=clean_name,
                value=c.value,
                domain=clean_dom,
                path=c.path or "/",
                expires_epoch=norm_exp,
                security=c.security,
            )
        )
    return tuple(sanitized)


def _strip_unquoted_dotenv_comment(stripped: str) -> str:
    match = re.search(r"\s+#", stripped)
    if match is not None:
        return stripped[: match.start()].strip()
    return stripped


def _parse_dotenv_value(raw_val: str) -> str:
    stripped = raw_val.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    if stripped[0] in ("'", '"'):
        quote = stripped[0]
        idx = 1
        chars: list[str] = []
        while idx < len(stripped):
            ch = stripped[idx]
            if quote == '"' and ch == "\\" and idx + 1 < len(stripped):
                nxt = stripped[idx + 1]
                if nxt in ('"', "\\"):
                    chars.append(nxt)
                    idx += 2
                    continue
                chars.append(ch)
                idx += 1
                continue
            if ch == quote:
                trailing = stripped[idx + 1 :].strip()
                if not trailing or trailing.startswith("#"):
                    return "".join(chars)
                break
            chars.append(ch)
            idx += 1
    return _strip_unquoted_dotenv_comment(stripped)


def parse_dotenv_file(dotenv_path: Path) -> dict[str, str]:
    """Parse KEY=VALUE lines from a local .env file without mutating os.environ."""
    try:
        if not dotenv_path.is_file():
            return {}
        raw_lines = dotenv_path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError):
        return {}
    entries: dict[str, str] = {}
    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^export\s+", "", line).strip()
        key, sep, val = line.partition("=")
        if not sep:
            continue
        clean_key = key.strip()
        if clean_key:
            entries[clean_key] = _parse_dotenv_value(val)
    return entries


def resolve_default_session_path(dotenv_path: Path | None = None) -> Path:
    """Resolve session path from PC_SESSION_PATH env, .env, or ~/.personal-capital/session.json."""
    override = os.environ.get("PC_SESSION_PATH", "").strip()
    if override:
        return Path(override).expanduser()
    candidate_dotenv = dotenv_path if dotenv_path is not None else Path(".env")
    dotenv_override = (
        parse_dotenv_file(candidate_dotenv.expanduser()).get("PC_SESSION_PATH", "").strip()
    )
    if dotenv_override:
        return Path(dotenv_override).expanduser()
    return DEFAULT_SESSION_PATH


def generate_device_fingerprint() -> str:
    """Generate a random 32-hex-character device fingerprint unique to this local install."""
    return secrets.token_hex(16)


@dataclass(frozen=True, slots=True)
class SessionState:
    """Immutable snapshot of a persisted Empower Personal Dashboard session."""

    csrf: str
    cookies: tuple[CookieRecord, ...]
    last_server_change_id: int = -1
    device_fingerprint: str = ""
    base_url: str = DEFAULT_API_BASE_URL
    user_agent: str = DEFAULT_USER_AGENT
    username_hint: str = ""
    saved_at_epoch: float = 0.0
    refresh_status: SessionRefreshStatus = SessionRefreshStatus.ALLOWED


def has_insecure_posix_permissions(path: Path) -> bool:
    if platform.system() == "Windows":
        return False
    mode = path.stat().st_mode
    return (mode & 0o077) != 0


def _opt_str(value: object, *, default: str = "") -> str:
    return value if isinstance(value, str) else default


def parse_finite_int(value: object) -> int | None:
    """Convert an int or finite float JSON number to int, rejecting bools and NaN/Inf."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(value)
    return None


class SessionStore:
    """Manages loading, saving, and applying SessionState on disk or in memory."""

    def __init__(
        self,
        path: Path | None = None,
        *,
        persistence: SessionPersistence = SessionPersistence.DISK,
    ) -> None:
        if persistence == SessionPersistence.MEMORY and path is not None:
            raise EmpowerConfigurationError(
                "Cannot combine SessionPersistence.MEMORY with an explicit disk path."
            )
        self._persistence = persistence
        self._path = (
            DEFAULT_SESSION_PATH
            if persistence == SessionPersistence.MEMORY
            else (path if path is not None else resolve_default_session_path()).expanduser()
        )
        self._memory_state: SessionState | None = None

    @property
    def path(self) -> Path:
        return self._path

    @property
    def persistence(self) -> SessionPersistence:
        return self._persistence

    def load(self) -> SessionState | None:
        """Load session from disk (or memory), returning None if absent or malformed."""
        if self._persistence == SessionPersistence.MEMORY:
            return self._memory_state
        try:
            if not self._path.exists():
                return None
            if has_insecure_posix_permissions(self._path):
                raise EmpowerConfigurationError(
                    f"Refusing to load world/group-readable session file {self._path}. "
                    f"Run `chmod 600 {self._path}`."
                )
            decoded: object = json.loads(self._path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None

        if not is_str_dict(decoded):
            return None
        version_raw = decoded.get("version")
        if isinstance(version_raw, bool) or version_raw != SESSION_SCHEMA_VERSION:
            return None

        raw_cookies = decoded.get("cookies")
        if not is_obj_list(raw_cookies):
            return None

        cookies: list[CookieRecord] = []
        for entry in raw_cookies:
            if not is_str_dict(entry):
                continue
            name = _opt_str(entry.get("name")).strip()
            if not name:
                continue
            parsed_exp = parse_finite_int(entry.get("expires_epoch"))
            expires_val = parsed_exp if parsed_exp is not None and parsed_exp > 0 else None
            sec_raw = _opt_str(entry.get("security"), default=CookieSecurity.SECURE_ONLY.value)
            security = (
                CookieSecurity(sec_raw)
                if sec_raw in (CookieSecurity.SECURE_ONLY.value, CookieSecurity.ANY_SCHEME.value)
                else CookieSecurity.SECURE_ONLY
            )
            cookies.append(
                CookieRecord(
                    name=name,
                    value=_opt_str(entry.get("value")),
                    domain=_opt_str(entry.get("domain")),
                    path=_opt_str(entry.get("path"), default="/") or "/",
                    expires_epoch=expires_val,
                    security=security,
                )
            )

        raw_base = _opt_str(decoded.get("base_url"), default=DEFAULT_API_BASE_URL).strip()
        base_url = (raw_base or DEFAULT_API_BASE_URL).rstrip("/")
        if base_url not in ALLOWED_BASE_URLS:
            raise EmpowerConfigurationError(
                f"Session file {self._path} specifies untrusted base_url {base_url!r}."
            )

        sanitized_cookies = sanitize_session_cookies(
            cookies,
            default_domain=default_cookie_domain_for_base_url(base_url),
        )
        csrf = _opt_str(decoded.get("csrf"))
        if not csrf and not sanitized_cookies:
            return None

        fingerprint = _opt_str(decoded.get("device_fingerprint")).strip()
        if not fingerprint:
            fingerprint = generate_device_fingerprint()

        change_id_parsed = parse_finite_int(decoded.get("last_server_change_id"))
        change_id = change_id_parsed if change_id_parsed is not None else -1

        saved_at_raw = decoded.get("saved_at_epoch")
        saved_at = 0.0
        if isinstance(saved_at_raw, (int, float)) and not isinstance(saved_at_raw, bool):
            try:
                candidate_saved_at = float(saved_at_raw)
            except OverflowError:
                candidate_saved_at = 0.0
            if math.isfinite(candidate_saved_at):
                saved_at = candidate_saved_at
        user_agent = _opt_str(decoded.get("user_agent"), default=DEFAULT_USER_AGENT).strip()

        return SessionState(
            csrf=csrf,
            cookies=sanitized_cookies,
            last_server_change_id=change_id,
            device_fingerprint=fingerprint,
            base_url=base_url,
            user_agent=user_agent or DEFAULT_USER_AGENT,
            username_hint=_opt_str(decoded.get("username_hint")),
            saved_at_epoch=saved_at,
            refresh_status=(
                SessionRefreshStatus.BLOCKED
                if decoded.get("refresh_status") == SessionRefreshStatus.BLOCKED.value
                else SessionRefreshStatus.ALLOWED
            ),
        )

    def load_or_none_on_invalid(self) -> SessionState | None:
        """Load existing session if valid, returning None if corrupt or insecure."""
        try:
            return self.load()
        except EmpowerConfigurationError:
            return None

    def save(self, state: SessionState) -> SessionState:
        """Persist SessionState atomically with owner-only (0600) permissions."""
        clean_base = state.base_url.rstrip("/")
        if clean_base not in ALLOWED_BASE_URLS:
            raise EmpowerConfigurationError(
                f"Refusing to persist untrusted base_url {state.base_url!r}."
            )
        fingerprint = state.device_fingerprint
        if not fingerprint:
            existing = self.load_or_none_on_invalid()
            fingerprint = (
                existing.device_fingerprint
                if existing is not None and existing.device_fingerprint
                else generate_device_fingerprint()
            )

        saved_at = (
            state.saved_at_epoch
            if math.isfinite(state.saved_at_epoch) and state.saved_at_epoch > 0.0
            else time.time()
        )
        filtered_cookies = sanitize_session_cookies(
            state.cookies,
            default_domain=default_cookie_domain_for_base_url(clean_base),
        )
        normalized = SessionState(
            csrf=state.csrf,
            cookies=filtered_cookies,
            last_server_change_id=state.last_server_change_id,
            device_fingerprint=fingerprint,
            base_url=clean_base,
            user_agent=state.user_agent or DEFAULT_USER_AGENT,
            username_hint=state.username_hint,
            saved_at_epoch=saved_at,
            refresh_status=state.refresh_status,
        )
        if self._persistence == SessionPersistence.MEMORY:
            self._memory_state = normalized
            return normalized

        payload: dict[str, Any] = {
            "version": SESSION_SCHEMA_VERSION,
            "csrf": normalized.csrf,
            "last_server_change_id": normalized.last_server_change_id,
            "device_fingerprint": normalized.device_fingerprint,
            "base_url": normalized.base_url,
            "user_agent": normalized.user_agent,
            "username_hint": normalized.username_hint,
            "saved_at_epoch": normalized.saved_at_epoch,
            "refresh_status": normalized.refresh_status.value,
            "cookies": [
                {
                    "name": c.name,
                    "value": c.value,
                    "domain": c.domain,
                    "path": c.path,
                    "expires_epoch": c.expires_epoch,
                    "security": c.security.value,
                }
                for c in normalized.cookies
            ],
        }
        write_private_atomic(self._path, json.dumps(payload, indent=2) + "\n")
        return normalized

    def clear(self) -> None:
        """Delete the persisted session file (or clear in-memory state) if present."""
        if self._persistence == SessionPersistence.MEMORY:
            self._memory_state = None
            return
        self._path.unlink(missing_ok=True)

    def snapshot_from_runtime(
        self,
        *,
        transport: HttpTransport,
        csrf: str,
        last_server_change_id: int,
        base_url: str = DEFAULT_API_BASE_URL,
        user_agent: str = DEFAULT_USER_AGENT,
        device_fingerprint: str = "",
        username_hint: str = "",
    ) -> SessionState:
        """Capture active transport cookies + RPC CSRF/change-id and save to store."""
        state = SessionState(
            csrf=csrf,
            cookies=transport.export_cookies(),
            last_server_change_id=last_server_change_id,
            device_fingerprint=device_fingerprint,
            base_url=base_url,
            user_agent=user_agent,
            username_hint=username_hint,
            saved_at_epoch=time.time(),
        )
        return self.save(state)
