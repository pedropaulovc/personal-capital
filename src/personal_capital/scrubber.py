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
from personal_capital.enums import CassetteMode, IdMappingMode, ScrubScope
from personal_capital.exceptions import EmpowerConfigurationError
from personal_capital.telemetry import (
    NORMALIZED_SECRET_TOKEN_KEYS,
    normalize_field_key,
    redact_text,
)

if TYPE_CHECKING:
    from pathlib import Path

_ID_FIELDS_ACCOUNT: frozenset[str] = frozenset(
    {"useraccountid", "accountid", "accountref", "usersiteid", "cashuseraccountid"}
)
_ID_LIST_FIELDS_ACCOUNT: frozenset[str] = frozenset(
    {"useraccountids", "linkeduseraccountidlist", "useraccounts", "linkedaccounts"}
)
_ID_FIELDS_TRANSACTION: frozenset[str] = frozenset({"usertransactionid", "recurringtransactionid"})
_ID_FIELDS_PERSON: frozenset[str] = frozenset(
    {"personid", "userguid", "guid", "deviceid", "userbudgetguid", "goalguid"}
)

_TEXT_PII_FIELDS: dict[str, str] = {
    "username": "user@example.test",
    "email": "user@example.test",
    "firstname": "Alex",
    "lastname": "Rivera",
    "middlename": "M.",
    "fullname": "Alex Rivera",
    "phone": "(555) 010-0100",
    "phonenumber": "(555) 010-0100",
    "devicename": "Synthetic Desktop Browser",
}

_TRAILING_DIGITS_PATTERN = re.compile(r"\d{4,}")
_MAX_SLUG_LENGTH = 80
SYNTHETIC_REDACTED_TOKEN = "synthetic-redacted-token"


@dataclass(frozen=True, slots=True)
class ScrubberSnapshot:
    """Point-in-time snapshot of FixtureScrubber ID mapping tables."""

    account_id_map: dict[str, int]
    assigned_account_ids: frozenset[str]
    next_account_id: int
    txn_id_map: dict[str, int]
    assigned_txn_ids: frozenset[str]
    next_txn_id: int
    person_id_map: dict[str, str]
    assigned_person_ids: frozenset[str]
    next_person_seq: int


def _is_ascii_digits(text: str) -> bool:
    return bool(text) and text.isascii() and text.isdigit()


class FixtureScrubber:
    """In-memory pseudonymous scrubber mapping real upstream IDs to stable synthetic IDs."""

    def __init__(self) -> None:
        self._account_id_map: dict[str, int] = {}
        self._assigned_account_ids: set[str] = set()
        self._next_account_id = 100001
        self._txn_id_map: dict[str, int] = {}
        self._assigned_txn_ids: set[str] = set()
        self._next_txn_id = 900001
        self._person_id_map: dict[str, str] = {}
        self._assigned_person_ids: set[str] = set()
        self._next_person_seq = 1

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

        if norm_field in NORMALIZED_SECRET_TOKEN_KEYS:
            return SYNTHETIC_REDACTED_TOKEN

        if (
            norm_field == "code"
            and scope == ScrubScope.REQUEST
            and parent_field != "errors"
            and isinstance(value, (int, str))
        ):
            return SYNTHETIC_REDACTED_TOKEN

        if norm_field in _TEXT_PII_FIELDS and isinstance(value, str):
            return _TEXT_PII_FIELDS[norm_field]

        if norm_field in _ID_FIELDS_ACCOUNT and isinstance(value, (int, str)):
            return self._resolve_account_id(value, id_mode=id_mode)

        if norm_field in _ID_LIST_FIELDS_ACCOUNT:
            return self._scrub_int_ids_field(
                value,
                singular_field="userAccountId",
                resolver=self._resolve_account_id,
                parent_field=norm_field,
                scope=scope,
                id_mode=id_mode,
            )

        if norm_field in _ID_FIELDS_TRANSACTION and isinstance(value, (int, str)):
            return self._resolve_txn_id(value, id_mode=id_mode)

        if norm_field == "usertransactionids":
            return self._scrub_int_ids_field(
                value,
                singular_field="userTransactionId",
                resolver=self._resolve_txn_id,
                parent_field=norm_field,
                scope=scope,
                id_mode=id_mode,
            )

        if norm_field in _ID_FIELDS_PERSON and isinstance(value, (int, str)):
            return self._resolve_person_id(str(value).strip(), id_mode=id_mode)

        if norm_field == "personids":
            return self._scrub_person_ids_field(value, scope=scope, id_mode=id_mode)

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

    def _scrub_int_ids_field(
        self,
        value: Any,
        *,
        singular_field: str,
        resolver: Any,
        parent_field: str,
        scope: ScrubScope,
        id_mode: IdMappingMode,
    ) -> Any:
        if is_str_dict(value):
            return self._scrub_dict(
                value,
                parent_field=parent_field,
                scope=scope,
                id_mode=id_mode,
            )
        if is_obj_list(value) or is_obj_tuple(value):
            return [
                self.scrub_value(
                    item,
                    field_name=singular_field,
                    scope=scope,
                    id_mode=id_mode,
                )
                for item in value
            ]
        if isinstance(value, int):
            return resolver(value, id_mode=id_mode)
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
                        field_name=singular_field,
                        scope=scope,
                        id_mode=id_mode,
                    )
                    for item in parsed
                ]
                return json.dumps(scrubbed_items, separators=(",", ":"))
        if "," in stripped:
            parts = [part.strip() for part in stripped.split(",") if part.strip()]
            if parts and all(_is_ascii_digits(part) for part in parts):
                return ",".join(str(resolver(part, id_mode=id_mode)) for part in parts)
        if _is_ascii_digits(stripped):
            return str(resolver(stripped, id_mode=id_mode))
        return redact_text(value)

    def _scrub_person_ids_field(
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
                    field_name="personId",
                    scope=scope,
                    id_mode=id_mode,
                )
                for item in value
            ]
        if isinstance(value, int):
            return self._resolve_person_id(str(value), id_mode=id_mode)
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
                        field_name="personId",
                        scope=scope,
                        id_mode=id_mode,
                    )
                    for item in parsed
                ]
                return json.dumps(scrubbed_items, separators=(",", ":"))
        if "," in stripped:
            parts = [part.strip() for part in stripped.split(",") if part.strip()]
            if parts:
                return ",".join(self._resolve_person_id(part, id_mode=id_mode) for part in parts)
        return self._resolve_person_id(stripped, id_mode=id_mode)

    def _scrub_contact_value(self, raw_val: Any, *, raw_type: object) -> Any:
        if raw_val is None or isinstance(raw_val, bool):
            return raw_val
        if isinstance(raw_val, str) and not raw_val.strip():
            return raw_val
        contact_type = str(raw_type or "").strip().upper()
        if contact_type == "EMAIL" or (
            not contact_type and isinstance(raw_val, str) and "@" in raw_val
        ):
            return _TEXT_PII_FIELDS["email"]
        if contact_type in ("PHONE", "SMS", "MOBILE"):
            return _TEXT_PII_FIELDS["phone"]
        if not contact_type and isinstance(raw_val, (str, int, float)):
            return _TEXT_PII_FIELDS["phone"]
        return SYNTHETIC_REDACTED_TOKEN

    @staticmethod
    def _lookup_ci(mapping: dict[str, Any], target_norm: str) -> object:
        for k, v in mapping.items():
            if normalize_field_key(str(k)) == target_norm:
                return v
        return None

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
            if parent_field == "contacts" and normalize_field_key(key_str) == "value":
                result[key_str] = self._scrub_contact_value(
                    raw_val,
                    raw_type=self._lookup_ci(mapping, "type"),
                )
                continue
            if parent_field == "balances" and id_mode != IdMappingMode.PRESERVE_IDS:
                mapped_key = self._scrub_balance_map_key(key_str, id_mode=id_mode)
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

    def _scrub_balance_map_key(self, key: str, *, id_mode: IdMappingMode) -> str:
        if key.endswith("Annotation"):
            raw_id = key[: -len("Annotation")]
            if _is_ascii_digits(raw_id):
                mapped = self._resolve_account_id(raw_id, id_mode=id_mode)
                return f"{mapped}Annotation"
            return key
        if _is_ascii_digits(key):
            return str(self._resolve_account_id(key, id_mode=id_mode))
        return key

    def _scrub_string(self, text: str, *, norm_field: str) -> str:
        cleaned = redact_text(text)
        if norm_field in (
            "originalname",
            "originalaccountname",
            "accountnumber",
            "maskedaccountnumber",
        ):
            return _TRAILING_DIGITS_PATTERN.sub("0000", cleaned)
        return cleaned

    def _resolve_account_id(self, value: int | str, *, id_mode: IdMappingMode) -> int | str:
        resolved, self._next_account_id = self._resolve_int_id(
            value,
            table=self._account_id_map,
            assigned_set=self._assigned_account_ids,
            next_id=self._next_account_id,
            id_mode=id_mode,
        )
        return resolved

    def _resolve_txn_id(self, value: int | str, *, id_mode: IdMappingMode) -> int | str:
        resolved, self._next_txn_id = self._resolve_int_id(
            value,
            table=self._txn_id_map,
            assigned_set=self._assigned_txn_ids,
            next_id=self._next_txn_id,
            id_mode=id_mode,
        )
        return resolved

    @staticmethod
    def _resolve_int_id(
        value: int | str,
        *,
        table: dict[str, int],
        assigned_set: set[str],
        next_id: int,
        id_mode: IdMappingMode,
    ) -> tuple[int | str, int]:
        clean = str(value).strip()
        if id_mode == IdMappingMode.PRESERVE_IDS:
            return (clean if isinstance(value, str) else value), next_id
        if id_mode == IdMappingMode.REGISTER_LOADED_IDS:
            if _is_ascii_digits(clean):
                assigned_set.add(clean)
                numeric = int(clean)
                if numeric >= next_id:
                    next_id = numeric + 1
            return (clean if isinstance(value, str) else value), next_id
        if id_mode == IdMappingMode.PEEK_EXISTING_IDS:
            peeked = table.get(clean)
            if peeked is None:
                return (clean if isinstance(value, str) else value), next_id
            return (str(peeked) if isinstance(value, str) else peeked), next_id

        # IdMappingMode.REMAP_IDS
        if clean in assigned_set and _is_ascii_digits(clean):
            mapped = int(clean)
            return (str(mapped) if isinstance(value, str) else mapped), next_id

        existing = table.get(clean)
        if existing is not None:
            return (str(existing) if isinstance(value, str) else existing), next_id

        while str(next_id) in assigned_set:
            next_id += 1
        mapped = next_id
        next_id += 1
        table[clean] = mapped
        assigned_set.add(str(mapped))
        return (str(mapped) if isinstance(value, str) else mapped), next_id

    def _resolve_person_id(self, clean_id: str, *, id_mode: IdMappingMode) -> str:
        if not clean_id or id_mode == IdMappingMode.PRESERVE_IDS:
            return clean_id
        if id_mode == IdMappingMode.REGISTER_LOADED_IDS:
            self._assigned_person_ids.add(clean_id)
            if clean_id.startswith("person-"):
                suffix = clean_id[len("person-") :]
                if _is_ascii_digits(suffix):
                    seq = int(suffix)
                    if seq >= self._next_person_seq:
                        self._next_person_seq = seq + 1
            return clean_id
        if id_mode == IdMappingMode.PEEK_EXISTING_IDS:
            return self._person_id_map.get(clean_id, clean_id)
        if clean_id in self._assigned_person_ids:
            return clean_id
        existing = self._person_id_map.get(clean_id)
        if existing is not None:
            return existing
        while f"person-{self._next_person_seq:03d}" in self._assigned_person_ids:
            self._next_person_seq += 1
        assigned = f"person-{self._next_person_seq:03d}"
        self._next_person_seq += 1
        self._person_id_map[clean_id] = assigned
        self._assigned_person_ids.add(assigned)
        return assigned

    def snapshot_state(self) -> ScrubberSnapshot:
        """Capture a point-in-time snapshot of all in-memory ID mapping tables."""
        return ScrubberSnapshot(
            account_id_map=dict(self._account_id_map),
            assigned_account_ids=frozenset(self._assigned_account_ids),
            next_account_id=self._next_account_id,
            txn_id_map=dict(self._txn_id_map),
            assigned_txn_ids=frozenset(self._assigned_txn_ids),
            next_txn_id=self._next_txn_id,
            person_id_map=dict(self._person_id_map),
            assigned_person_ids=frozenset(self._assigned_person_ids),
            next_person_seq=self._next_person_seq,
        )

    def restore_state(self, snapshot: ScrubberSnapshot) -> None:
        """Restore in-memory ID mapping tables from a prior snapshot."""
        self._account_id_map = dict(snapshot.account_id_map)
        self._assigned_account_ids = set(snapshot.assigned_account_ids)
        self._next_account_id = snapshot.next_account_id
        self._txn_id_map = dict(snapshot.txn_id_map)
        self._assigned_txn_ids = set(snapshot.assigned_txn_ids)
        self._next_txn_id = snapshot.next_txn_id
        self._person_id_map = dict(snapshot.person_id_map)
        self._assigned_person_ids = set(snapshot.assigned_person_ids)
        self._next_person_seq = snapshot.next_person_seq

    def register_loaded_synthetic_ids(
        self,
        value: Any,
        *,
        scope: ScrubScope = ScrubScope.RESPONSE,
    ) -> None:
        """Reserve already-scrubbed synthetic IDs without allocating copies or running regexes."""
        _ = scope
        self._walk_register_ids(value)

    def _walk_register_ids(
        self,
        value: Any,
        *,
        field_name: str = "",
    ) -> None:
        if value is None or isinstance(value, bool):
            return

        norm_field = normalize_field_key(field_name)
        if norm_field in _ID_FIELDS_ACCOUNT and isinstance(value, (int, str)):
            self._resolve_account_id(value, id_mode=IdMappingMode.REGISTER_LOADED_IDS)
            return

        if norm_field in _ID_LIST_FIELDS_ACCOUNT:
            self._register_int_ids_field(
                value,
                singular_field="userAccountId",
                resolver=self._resolve_account_id,
                parent_field=norm_field,
            )
            return

        if norm_field in _ID_FIELDS_TRANSACTION and isinstance(value, (int, str)):
            self._resolve_txn_id(value, id_mode=IdMappingMode.REGISTER_LOADED_IDS)
            return

        if norm_field == "usertransactionids":
            self._register_int_ids_field(
                value,
                singular_field="userTransactionId",
                resolver=self._resolve_txn_id,
                parent_field=norm_field,
            )
            return

        if norm_field in _ID_FIELDS_PERSON and isinstance(value, (int, str)):
            self._resolve_person_id(str(value).strip(), id_mode=IdMappingMode.REGISTER_LOADED_IDS)
            return

        if norm_field == "personids":
            self._register_person_ids_field(value)
            return

        if is_str_dict(value):
            for raw_key, raw_val in value.items():
                key_str = str(raw_key)
                if norm_field == "balances":
                    self._scrub_balance_map_key(key_str, id_mode=IdMappingMode.REGISTER_LOADED_IDS)
                self._walk_register_ids(raw_val, field_name=key_str)
            return

        if is_obj_list(value) or is_obj_tuple(value):
            for item in value:
                self._walk_register_ids(item, field_name=field_name)

    def _register_int_ids_field(
        self,
        value: Any,
        *,
        singular_field: str,
        resolver: Any,
        parent_field: str,
    ) -> None:
        if is_str_dict(value):
            for raw_key, raw_val in value.items():
                key_str = str(raw_key)
                if parent_field == "balances":
                    self._scrub_balance_map_key(key_str, id_mode=IdMappingMode.REGISTER_LOADED_IDS)
                self._walk_register_ids(raw_val, field_name=key_str)
            return
        if is_obj_list(value) or is_obj_tuple(value):
            for item in value:
                self._walk_register_ids(item, field_name=singular_field)
            return
        if isinstance(value, int):
            resolver(value, id_mode=IdMappingMode.REGISTER_LOADED_IDS)
            return
        if not isinstance(value, str):
            return

        stripped = value.strip()
        if not stripped:
            return
        if stripped.startswith("["):
            try:
                parsed: object = json.loads(stripped)
            except json.JSONDecodeError:
                return
            if is_obj_list(parsed):
                for item in parsed:
                    self._walk_register_ids(item, field_name=singular_field)
            return
        if "," in stripped:
            parts = [part.strip() for part in stripped.split(",") if part.strip()]
            if parts and all(_is_ascii_digits(part) for part in parts):
                for part in parts:
                    resolver(part, id_mode=IdMappingMode.REGISTER_LOADED_IDS)
            return
        if _is_ascii_digits(stripped):
            resolver(stripped, id_mode=IdMappingMode.REGISTER_LOADED_IDS)

    def _register_person_ids_field(self, value: Any) -> None:
        if is_obj_list(value) or is_obj_tuple(value):
            for item in value:
                self._walk_register_ids(item, field_name="personId")
            return
        if isinstance(value, int):
            self._resolve_person_id(str(value), id_mode=IdMappingMode.REGISTER_LOADED_IDS)
            return
        if not isinstance(value, str):
            return

        stripped = value.strip()
        if not stripped:
            return
        if stripped.startswith("["):
            try:
                parsed: object = json.loads(stripped)
            except json.JSONDecodeError:
                return
            if is_obj_list(parsed):
                for item in parsed:
                    self._walk_register_ids(item, field_name="personId")
            return
        if "," in stripped:
            for part in (p.strip() for p in stripped.split(",") if p.strip()):
                self._resolve_person_id(part, id_mode=IdMappingMode.REGISTER_LOADED_IDS)
            return
        self._resolve_person_id(stripped, id_mode=IdMappingMode.REGISTER_LOADED_IDS)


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
        self._seeded_files: set[Path] = set()
        self._initial_scan_done = 0

    @property
    def directory(self) -> Path:
        return self._directory

    @property
    def scrubber(self) -> FixtureScrubber:
        return self._scrubber

    def path_for_key(self, key: str) -> Path:
        return self._directory / f"{key}.json"

    def _seed_existing_cassettes(self) -> None:
        if self._initial_scan_done:
            return
        self._initial_scan_done = 1
        if not self._directory.is_dir():
            return
        for candidate in sorted(self._directory.glob("*.json")):
            if candidate in self._seeded_files:
                continue
            try:
                decoded: object = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not is_str_dict(decoded):
                continue
            self._seeded_files.add(candidate)
            req_raw = decoded.get("request_payload")
            if is_str_dict(req_raw):
                self._scrubber.register_loaded_synthetic_ids(req_raw, scope=ScrubScope.REQUEST)
            resp_raw = decoded.get("response_json")
            if resp_raw is not None:
                self._scrubber.register_loaded_synthetic_ids(resp_raw, scope=ScrubScope.RESPONSE)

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
        self._seed_existing_cassettes()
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
        if target not in self._seeded_files:
            self._seeded_files.add(target)
            self._scrubber.register_loaded_synthetic_ids(req_payload, scope=ScrubScope.REQUEST)
            if response_json is not None:
                self._scrubber.register_loaded_synthetic_ids(
                    response_json,
                    scope=ScrubScope.RESPONSE,
                )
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
        mode: CassetteMode = CassetteMode.RECORD_OVERWRITE,
    ) -> CassetteEntry:
        if mode not in (CassetteMode.RECORD_ONCE, CassetteMode.RECORD_OVERWRITE):
            raise EmpowerConfigurationError(
                "CassetteStore.save requires RECORD_ONCE or RECORD_OVERWRITE mode; "
                f"got {mode.value!r}."
            )
        self._directory.mkdir(parents=True, exist_ok=True)
        if mode == CassetteMode.RECORD_ONCE:
            self._seed_existing_cassettes()
            if key is not None:
                explicit_target = self.path_for_key(key)
                if explicit_target.exists():
                    existing = self.load(key)
                    if existing is not None:
                        return existing

        clean_url = redact_text(url)
        prior_scrubber_state = self._scrubber.snapshot_state()
        prior_seeded = set(self._seeded_files)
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
        target = self.path_for_key(resolved_key)
        if mode == CassetteMode.RECORD_ONCE and target.exists():
            self._scrubber.restore_state(prior_scrubber_state)
            self._seeded_files = prior_seeded
            existing = self.load(resolved_key)
            if existing is not None:
                return existing
            scrubbed_payload_dict = self.scrub_request_payload(request_payload)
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

        target.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self._seeded_files.add(target)
        return CassetteEntry(
            key=resolved_key,
            method=method.upper(),
            url=clean_url,
            request_payload=scrubbed_payload_dict,
            status_code=status_code,
            response_headers=scrubbed_headers,
            response_body=scrubbed_body,
        )
