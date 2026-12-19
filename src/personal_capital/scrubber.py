"""Deterministic PII/secret VCR fixture scrubber and offline cassette store.

Preserves relational foreign-key consistency across endpoints (e.g. userAccountId in
getAccounts2 matches userAccountId in getHoldings and getUserTransactions) while
replacing real identifiers, emails, phone numbers, tokens, cookies, and account
digits with synthetic test values. Never persists real-to-synthetic de-anonymization
tables into the cassette directory.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from personal_capital._typing import is_obj_list, is_obj_tuple, is_str_dict
from personal_capital.enums import IdMappingMode, ScrubScope
from personal_capital.telemetry import NORMALIZED_SENSITIVE_KEYS, normalize_field_key, redact_text

if TYPE_CHECKING:
    from pathlib import Path

_SECRET_TOKEN_FIELDS: frozenset[str] = NORMALIZED_SENSITIVE_KEYS - frozenset(
    {
        "code",
        "email",
        "phone",
        "phonenumber",
        "username",
    }
)

_ID_FIELDS_ACCOUNT: frozenset[str] = frozenset({"useraccountid", "accountid", "usersiteid"})
_ID_FIELDS_TRANSACTION: frozenset[str] = frozenset({"usertransactionid"})
_ID_FIELDS_PERSON: frozenset[str] = frozenset({"personid", "userguid", "guid"})

_TEXT_PII_FIELDS: dict[str, str] = {
    "username": "user@example.test",
    "email": "user@example.test",
    "firstname": "Alex",
    "lastname": "Rivera",
    "fullname": "Alex Rivera",
    "phone": "(555) 010-0100",
    "phonenumber": "(555) 010-0100",
    "devicename": "Synthetic Desktop Browser",
}

_TRAILING_DIGITS_PATTERN = re.compile(r"\d{4,}")
_MAX_SLUG_LENGTH = 80


class FixtureScrubber:
    """In-memory pseudonymous scrubber mapping real upstream IDs to stable synthetic IDs."""

    def __init__(self) -> None:
        self._account_id_map: dict[str, int] = {}
        self._assigned_account_ids: set[str] = set()
        self._txn_id_map: dict[str, int] = {}
        self._assigned_txn_ids: set[str] = set()
        self._person_id_map: dict[str, str] = {}
        self._assigned_person_ids: set[str] = set()

    def scrub_value(
        self,
        value: Any,
        *,
        field_name: str = "",
        parent_field: str = "",
        scope: ScrubScope = ScrubScope.RESPONSE,
        id_mode: IdMappingMode = IdMappingMode.REMAP_IDS,
    ) -> Any:
        """Recursively scrub a decoded JSON value or header map."""
        norm_field = normalize_field_key(field_name)

        if value is None or isinstance(value, bool):
            return value

        if norm_field in _SECRET_TOKEN_FIELDS:
            return "synthetic-redacted-token"

        if (
            norm_field == "code"
            and scope == ScrubScope.REQUEST
            and parent_field != "errors"
            and isinstance(value, (int, str))
        ):
            return "synthetic-redacted-token"

        if norm_field in _TEXT_PII_FIELDS and isinstance(value, str):
            return _TEXT_PII_FIELDS[norm_field]

        if norm_field in _ID_FIELDS_ACCOUNT and isinstance(value, (int, str)):
            clean_val = str(value).strip()
            if id_mode == IdMappingMode.PRESERVE_IDS:
                return clean_val if isinstance(value, str) else value
            if id_mode == IdMappingMode.PEEK_EXISTING_IDS:
                peeked = self._account_id_map.get(clean_val)
                if peeked is not None:
                    return str(peeked) if isinstance(value, str) else peeked
                return clean_val if isinstance(value, str) else value
            mapped = self._map_int_id(
                clean_val,
                self._account_id_map,
                self._assigned_account_ids,
                base=100000,
            )
            return str(mapped) if isinstance(value, str) else mapped

        if norm_field == "useraccountids":
            return self._scrub_account_ids_field(value, scope=scope, id_mode=id_mode)

        if norm_field in _ID_FIELDS_TRANSACTION and isinstance(value, (int, str)):
            clean_val = str(value).strip()
            if id_mode == IdMappingMode.PRESERVE_IDS:
                return clean_val if isinstance(value, str) else value
            if id_mode == IdMappingMode.PEEK_EXISTING_IDS:
                peeked = self._txn_id_map.get(clean_val)
                if peeked is not None:
                    return str(peeked) if isinstance(value, str) else peeked
                return clean_val if isinstance(value, str) else value
            mapped = self._map_int_id(
                clean_val,
                self._txn_id_map,
                self._assigned_txn_ids,
                base=900000,
            )
            return str(mapped) if isinstance(value, str) else mapped

        if norm_field in _ID_FIELDS_PERSON and isinstance(value, (int, str)):
            clean_val = str(value).strip()
            if id_mode == IdMappingMode.PRESERVE_IDS:
                return clean_val
            if id_mode == IdMappingMode.PEEK_EXISTING_IDS:
                return self._person_id_map.get(clean_val, clean_val)
            return self._map_person_id(clean_val)

        if is_str_dict(value):
            return self._scrub_dict(
                value,
                parent_field=norm_field,
                scope=scope,
                id_mode=id_mode,
            )

        if is_obj_list(value) or is_obj_tuple(value):
            return [
                self.scrub_value(
                    item,
                    field_name=field_name,
                    parent_field=norm_field,
                    scope=scope,
                    id_mode=id_mode,
                )
                for item in value
            ]

        if isinstance(value, str):
            return self._scrub_string(value, norm_field=norm_field)

        return value

    def _scrub_account_ids_field(
        self,
        value: Any,
        *,
        scope: ScrubScope,
        id_mode: IdMappingMode,
    ) -> Any:
        if is_obj_list(value) or is_obj_tuple(value):
            return [
                self.scrub_value(
                    item,
                    field_name="userAccountId",
                    scope=scope,
                    id_mode=id_mode,
                )
                for item in value
            ]
        if isinstance(value, int):
            if id_mode == IdMappingMode.PRESERVE_IDS:
                return value
            if id_mode == IdMappingMode.PEEK_EXISTING_IDS:
                return self._account_id_map.get(str(value), value)
            return self._map_int_id(
                str(value),
                self._account_id_map,
                self._assigned_account_ids,
                base=100000,
            )
        if not isinstance(value, str):
            return value

        stripped = value.strip()
        if not stripped:
            return value
        if stripped.startswith("["):
            try:
                parsed: object = json.loads(stripped)
            except json.JSONDecodeError:
                return redact_text(value)
            if is_obj_list(parsed):
                scrubbed_items = [
                    self.scrub_value(
                        item,
                        field_name="userAccountId",
                        scope=scope,
                        id_mode=id_mode,
                    )
                    for item in parsed
                ]
                return json.dumps(scrubbed_items, separators=(",", ":"))
        if "," in stripped:
            parts = [part.strip() for part in stripped.split(",") if part.strip()]
            if parts and all(part.isdigit() for part in parts):
                if id_mode == IdMappingMode.PRESERVE_IDS:
                    return ",".join(parts)
                if id_mode == IdMappingMode.PEEK_EXISTING_IDS:
                    return ",".join(str(self._account_id_map.get(p, p)) for p in parts)
                mapped_parts = [
                    str(
                        self._map_int_id(
                            part,
                            self._account_id_map,
                            self._assigned_account_ids,
                            base=100000,
                        )
                    )
                    for part in parts
                ]
                return ",".join(mapped_parts)
        if stripped.isdigit():
            if id_mode == IdMappingMode.PRESERVE_IDS:
                return stripped
            if id_mode == IdMappingMode.PEEK_EXISTING_IDS:
                return str(self._account_id_map.get(stripped, stripped))
            return str(
                self._map_int_id(
                    stripped,
                    self._account_id_map,
                    self._assigned_account_ids,
                    base=100000,
                )
            )
        return redact_text(value)

    def _scrub_dict(
        self,
        mapping: dict[str, Any],
        *,
        parent_field: str,
        scope: ScrubScope,
        id_mode: IdMappingMode,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for raw_key, raw_val in mapping.items():
            key_str = str(raw_key)
            if parent_field == "balances" and id_mode == IdMappingMode.REMAP_IDS:
                mapped_key = self._scrub_balance_map_key(key_str)
                result[mapped_key] = self.scrub_value(
                    raw_val,
                    field_name=mapped_key,
                    parent_field=parent_field,
                    scope=scope,
                    id_mode=id_mode,
                )
                continue
            result[key_str] = self.scrub_value(
                raw_val,
                field_name=key_str,
                parent_field=parent_field,
                scope=scope,
                id_mode=id_mode,
            )
        return result

    def _scrub_balance_map_key(self, key: str) -> str:
        if key.endswith("Annotation"):
            raw_id = key[: -len("Annotation")]
            if raw_id.isdigit():
                mapped = self._map_int_id(
                    raw_id,
                    self._account_id_map,
                    self._assigned_account_ids,
                    base=100000,
                )
                return f"{mapped}Annotation"
            return key
        if key.isdigit():
            mapped = self._map_int_id(
                key,
                self._account_id_map,
                self._assigned_account_ids,
                base=100000,
            )
            return str(mapped)
        return key

    def _scrub_string(self, text: str, *, norm_field: str) -> str:
        cleaned = redact_text(text)
        if norm_field in ("originalname", "accountnumber", "maskedaccountnumber"):
            return _TRAILING_DIGITS_PATTERN.sub("0000", cleaned)
        return cleaned

    @staticmethod
    def _map_int_id(
        raw_id: str,
        table: dict[str, int],
        assigned_set: set[str],
        *,
        base: int,
    ) -> int:
        if raw_id in assigned_set:
            return int(raw_id)
        existing = table.get(raw_id)
        if existing is not None:
            return existing
        assigned = base + len(table) + 1
        while str(assigned) in assigned_set:
            assigned += 1
        table[raw_id] = assigned
        assigned_set.add(str(assigned))
        return assigned

    def _map_person_id(self, raw_id: str) -> str:
        if raw_id in self._assigned_person_ids:
            return raw_id
        existing = self._person_id_map.get(raw_id)
        if existing is not None:
            return existing
        seq = len(self._person_id_map) + 1
        assigned = f"person-{seq:03d}"
        while assigned in self._assigned_person_ids:
            seq += 1
            assigned = f"person-{seq:03d}"
        self._person_id_map[raw_id] = assigned
        self._assigned_person_ids.add(assigned)
        return assigned

    def register_loaded_synthetic_ids(self, value: Any, *, field_name: str = "") -> None:
        """Reserve already-scrubbed synthetic IDs loaded from cached cassettes."""
        norm = normalize_field_key(field_name)
        if (
            norm in _ID_FIELDS_ACCOUNT
            and isinstance(value, (int, str))
            and not isinstance(value, bool)
        ):
            clean = str(value).strip()
            if clean.isdigit():
                self._assigned_account_ids.add(clean)
            return
        if (
            norm in _ID_FIELDS_TRANSACTION
            and isinstance(value, (int, str))
            and not isinstance(value, bool)
        ):
            clean = str(value).strip()
            if clean.isdigit():
                self._assigned_txn_ids.add(clean)
            return
        if (
            norm in _ID_FIELDS_PERSON
            and isinstance(value, (int, str))
            and not isinstance(value, bool)
        ):
            clean = str(value).strip()
            if clean:
                self._assigned_person_ids.add(clean)
            return
        if is_str_dict(value):
            for k, v in value.items():
                self.register_loaded_synthetic_ids(v, field_name=str(k))
            return
        if is_obj_list(value) or is_obj_tuple(value):
            for item in value:
                self.register_loaded_synthetic_ids(item, field_name=field_name)


_STATELESS_KEY_SCRUBBER = FixtureScrubber()


def _hash_normalized_payload(
    *,
    method: str,
    url: str,
    normalized_payload: dict[str, Any] | None,
) -> str:
    clean_url = redact_text(url)
    stable_payload: dict[str, Any] = {}
    if normalized_payload is not None:
        for k, v in sorted(normalized_payload.items()):
            if normalize_field_key(k) in ("csrf", "lastserverchangeid", "apiclient"):
                continue
            stable_payload[k] = v
    digest_source = json.dumps(
        {"method": method.upper(), "url": clean_url, "payload": stable_payload},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    short_hash = hashlib.sha256(digest_source.encode("utf-8")).hexdigest()[:12]
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", clean_url.split("://")[-1]).strip("_")
    bounded_slug = slug[:_MAX_SLUG_LENGTH].rstrip("_")
    return f"{method.upper()}_{bounded_slug}_{short_hash}"


def compute_cassette_key(
    *,
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    scrubber: FixtureScrubber | None = None,
) -> str:
    """Compute a bounded deterministic lookup key ignoring volatile auth/credential fields."""
    active_scrubber = scrubber if scrubber is not None else _STATELESS_KEY_SCRUBBER
    normalized_dict: dict[str, Any] | None = None
    if payload is not None:
        normalized = active_scrubber.scrub_value(
            payload,
            scope=ScrubScope.REQUEST,
            id_mode=IdMappingMode.PRESERVE_IDS,
        )
        normalized_dict = dict(normalized) if is_str_dict(normalized) else dict(payload)
    return _hash_normalized_payload(
        method=method,
        url=url,
        normalized_payload=normalized_dict,
    )


@dataclass(frozen=True, slots=True)
class CassetteEntry:
    """One scrubbed HTTP request/response pair persisted in a JSON cassette."""

    key: str
    method: str
    url: str
    request_payload: dict[str, Any]
    status_code: int
    response_headers: dict[str, str]
    response_body: str


class CassetteStore:
    """Directory-backed store of scrubbed JSON cassette files."""

    def __init__(self, directory: Path, *, scrubber: FixtureScrubber | None = None) -> None:
        self._directory = directory
        self._scrubber = scrubber if scrubber is not None else FixtureScrubber()

    @property
    def directory(self) -> Path:
        return self._directory

    @property
    def scrubber(self) -> FixtureScrubber:
        return self._scrubber

    def path_for_key(self, key: str) -> Path:
        return self._directory / f"{key}.json"

    def scrub_request_payload(self, payload: dict[str, Any] | None) -> dict[str, Any]:
        """Scrub a request payload using the store's in-memory relational ID mapper."""
        scrubbed = self._scrubber.scrub_value(
            payload or {},
            scope=ScrubScope.REQUEST,
            id_mode=IdMappingMode.REMAP_IDS,
        )
        return dict(scrubbed) if is_str_dict(scrubbed) else {}

    def peek_record_key(
        self,
        *,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
    ) -> str:
        """Compute a read-only cache lookup key without mutating scrubber ID maps."""
        peeked = self._scrubber.scrub_value(
            payload or {},
            scope=ScrubScope.REQUEST,
            id_mode=IdMappingMode.PEEK_EXISTING_IDS,
        )
        peeked_dict = dict(peeked) if is_str_dict(peeked) else {}
        return _hash_normalized_payload(
            method=method,
            url=url,
            normalized_payload=peeked_dict,
        )

    def record_key(
        self,
        *,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
    ) -> str:
        """Compute cassette key for live recording by scrubbing real IDs to synthetic IDs."""
        scrubbed_payload = self.scrub_request_payload(payload)
        return _hash_normalized_payload(
            method=method,
            url=url,
            normalized_payload=scrubbed_payload,
        )

    def replay_key(
        self,
        *,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
    ) -> str:
        """Compute cassette key for offline REPLAY_ONLY where payloads carry synthetic IDs."""
        return compute_cassette_key(
            method=method,
            url=url,
            payload=payload,
            scrubber=self._scrubber,
        )

    def load(self, key: str) -> CassetteEntry | None:
        target = self.path_for_key(key)
        if not target.exists():
            return None
        try:
            decoded: object = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not is_str_dict(decoded):
            return None

        raw_status = decoded.get("status_code", 200)
        if isinstance(raw_status, bool):
            return None
        try:
            status_code = int(raw_status)
        except (ValueError, TypeError):
            return None

        response_json = decoded.get("response_json")
        body_text = (
            json.dumps(response_json)
            if response_json is not None
            else str(decoded.get("response_body", ""))
        )
        headers_raw = decoded.get("response_headers")
        headers = {k: str(v) for k, v in headers_raw.items()} if is_str_dict(headers_raw) else {}
        req_raw = decoded.get("request_payload")
        req_payload: dict[str, Any] = dict(req_raw) if is_str_dict(req_raw) else {}
        self._scrubber.register_loaded_synthetic_ids(req_payload)
        if response_json is not None:
            self._scrubber.register_loaded_synthetic_ids(response_json)
        return CassetteEntry(
            key=str(decoded.get("key", key)),
            method=str(decoded.get("method", "POST")),
            url=str(decoded.get("url", "")),
            request_payload=req_payload,
            status_code=status_code,
            response_headers=headers,
            response_body=body_text,
        )

    def save(
        self,
        *,
        key: str | None = None,
        method: str,
        url: str,
        request_payload: dict[str, Any] | None,
        status_code: int,
        response_headers: dict[str, str],
        response_body: str,
    ) -> CassetteEntry:
        self._directory.mkdir(parents=True, exist_ok=True)
        clean_url = redact_text(url)
        scrubbed_payload_dict = self.scrub_request_payload(request_payload)
        resolved_key = (
            key
            if key is not None
            else _hash_normalized_payload(
                method=method,
                url=url,
                normalized_payload=scrubbed_payload_dict,
            )
        )
        scrubbed_headers: dict[str, str] = {}
        for h_key, h_val in response_headers.items():
            if normalize_field_key(h_key) in ("setcookie", "cfray"):
                continue
            scrubbed_headers[h_key] = str(self._scrubber.scrub_value(h_val, field_name=h_key))

        response_json: Any = None
        scrubbed_body = redact_text(response_body)
        try:
            decoded = json.loads(response_body)
        except json.JSONDecodeError:
            decoded = None

        if decoded is not None:
            response_json = self._scrubber.scrub_value(decoded)
            scrubbed_body = json.dumps(response_json)

        record: dict[str, Any] = {
            "key": resolved_key,
            "method": method.upper(),
            "url": clean_url,
            "request_payload": scrubbed_payload_dict,
            "status_code": status_code,
            "response_headers": scrubbed_headers,
        }
        if response_json is not None:
            record["response_json"] = response_json
        if response_json is None:
            record["response_body"] = scrubbed_body

        target = self.path_for_key(resolved_key)
        target.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return CassetteEntry(
            key=resolved_key,
            method=method.upper(),
            url=clean_url,
            request_payload=scrubbed_payload_dict,
            status_code=status_code,
            response_headers=scrubbed_headers,
            response_body=scrubbed_body,
        )
