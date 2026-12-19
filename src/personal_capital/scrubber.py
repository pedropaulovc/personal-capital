"""Deterministic PII/secret VCR fixture scrubber and offline cassette store.

Preserves relational foreign-key consistency across endpoints (e.g. userAccountId in
getAccounts2 matches userAccountId in getHoldings and getUserTransactions) while
replacing real identifiers, emails, phone numbers, tokens, cookies, and account
digits with synthetic test values.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from personal_capital._typing import is_obj_list, is_str_dict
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
_SCRUBBER_STATE_FILENAME = "_id_maps.json"


class FixtureScrubber:
    """Stateful pseudonymous scrubber mapping real upstream IDs to stable synthetic IDs."""

    def __init__(self) -> None:
        self._account_id_map: dict[str, int] = {}
        self._txn_id_map: dict[str, int] = {}
        self._person_id_map: dict[str, str] = {}

    def export_maps(self) -> dict[str, Any]:
        """Export current ID mapping tables so separate replay sessions resolve identically."""
        return {
            "account_id_map": dict(self._account_id_map),
            "txn_id_map": dict(self._txn_id_map),
            "person_id_map": dict(self._person_id_map),
        }

    def load_maps(self, state: dict[str, Any]) -> None:
        """Restore persisted ID mapping tables."""
        acct = state.get("account_id_map")
        if is_str_dict(acct):
            self._account_id_map = {
                k: int(v) for k, v in acct.items() if isinstance(v, int) and not isinstance(v, bool)
            }
        txn = state.get("txn_id_map")
        if is_str_dict(txn):
            self._txn_id_map = {
                k: int(v) for k, v in txn.items() if isinstance(v, int) and not isinstance(v, bool)
            }
        person = state.get("person_id_map")
        if is_str_dict(person):
            self._person_id_map = {k: str(v) for k, v in person.items()}

    def scrub_value(
        self,
        value: Any,
        *,
        field_name: str = "",
        parent_field: str = "",
    ) -> Any:
        """Recursively scrub a decoded JSON value or header map."""
        norm_field = normalize_field_key(field_name)

        if value is None or isinstance(value, bool):
            return value

        if norm_field in _SECRET_TOKEN_FIELDS:
            return "synthetic-redacted-token"

        if norm_field == "code" and parent_field != "errors" and isinstance(value, str):
            return "synthetic-redacted-token"

        if norm_field in _TEXT_PII_FIELDS and isinstance(value, str):
            return _TEXT_PII_FIELDS[norm_field]

        if norm_field in _ID_FIELDS_ACCOUNT and isinstance(value, (int, str)):
            mapped = self._map_int_id(str(value), self._account_id_map, base=100000)
            return str(mapped) if isinstance(value, str) else mapped

        if norm_field == "useraccountids" and is_obj_list(value):
            return [self.scrub_value(item, field_name="userAccountId") for item in value]

        if norm_field == "useraccountids" and isinstance(value, str) and value.startswith("["):
            try:
                parsed: object = json.loads(value)
            except json.JSONDecodeError:
                return value
            if is_obj_list(parsed):
                scrubbed_items = [
                    self.scrub_value(item, field_name="userAccountId") for item in parsed
                ]
                return json.dumps(scrubbed_items)

        if norm_field in _ID_FIELDS_TRANSACTION and isinstance(value, (int, str)):
            mapped = self._map_int_id(str(value), self._txn_id_map, base=900000)
            return str(mapped) if isinstance(value, str) else mapped

        if norm_field in _ID_FIELDS_PERSON and isinstance(value, (int, str)):
            return self._map_person_id(str(value))

        if is_str_dict(value):
            return self._scrub_dict(value, parent_field=norm_field)

        if is_obj_list(value):
            return [
                self.scrub_value(item, field_name=field_name, parent_field=norm_field)
                for item in value
            ]

        if isinstance(value, str):
            return self._scrub_string(value, norm_field=norm_field)

        return value

    def _scrub_dict(self, mapping: dict[str, Any], *, parent_field: str) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for raw_key, raw_val in mapping.items():
            key_str = str(raw_key)
            if parent_field == "balances":
                mapped_key = self._scrub_balance_map_key(key_str)
                result[mapped_key] = self.scrub_value(
                    raw_val,
                    field_name=mapped_key,
                    parent_field=parent_field,
                )
                continue
            result[key_str] = self.scrub_value(
                raw_val,
                field_name=key_str,
                parent_field=parent_field,
            )
        return result

    def _scrub_balance_map_key(self, key: str) -> str:
        if key.endswith("Annotation"):
            raw_id = key[: -len("Annotation")]
            if raw_id.isdigit():
                mapped = self._map_int_id(raw_id, self._account_id_map, base=100000)
                return f"{mapped}Annotation"
            return key
        if key.isdigit():
            mapped = self._map_int_id(key, self._account_id_map, base=100000)
            return str(mapped)
        return key

    def _scrub_string(self, text: str, *, norm_field: str) -> str:
        cleaned = redact_text(text)
        if norm_field in ("originalname", "accountnumber", "maskedaccountnumber"):
            return _TRAILING_DIGITS_PATTERN.sub("0000", cleaned)
        return cleaned

    @staticmethod
    def _map_int_id(raw_id: str, table: dict[str, int], *, base: int) -> int:
        if raw_id in {str(v) for v in table.values()}:
            return int(raw_id)
        existing = table.get(raw_id)
        if existing is not None:
            return existing
        assigned = base + len(table) + 1
        table[raw_id] = assigned
        return assigned

    def _map_person_id(self, raw_id: str) -> str:
        if raw_id in set(self._person_id_map.values()):
            return raw_id
        existing = self._person_id_map.get(raw_id)
        if existing is not None:
            return existing
        assigned = f"person-{len(self._person_id_map) + 1:03d}"
        self._person_id_map[raw_id] = assigned
        return assigned


def compute_cassette_key(
    *,
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
) -> str:
    """Compute a bounded deterministic lookup key ignoring volatile auth fields."""
    clean_url = redact_text(url)
    stable_payload: dict[str, Any] = {}
    if payload is not None:
        for k, v in sorted(payload.items()):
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
        self._load_persisted_maps()

    @property
    def directory(self) -> Path:
        return self._directory

    @property
    def scrubber(self) -> FixtureScrubber:
        return self._scrubber

    def path_for_key(self, key: str) -> Path:
        return self._directory / f"{key}.json"

    def scrub_request_payload(self, payload: dict[str, Any] | None) -> dict[str, Any]:
        """Scrub a request payload using the store's relational ID mapper."""
        scrubbed = self._scrubber.scrub_value(payload or {})
        return dict(scrubbed) if is_str_dict(scrubbed) else {}

    def key_for_request(
        self,
        *,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
    ) -> str:
        """Compute cassette key over the scrubbed request payload so record and replay match."""
        scrubbed_payload = self.scrub_request_payload(payload)
        return compute_cassette_key(method=method, url=url, payload=scrubbed_payload)

    def load(self, key: str) -> CassetteEntry | None:
        target = self.path_for_key(key)
        if not target.exists():
            return None
        try:
            decoded: object = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not is_str_dict(decoded):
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
        return CassetteEntry(
            key=str(decoded.get("key", key)),
            method=str(decoded.get("method", "POST")),
            url=str(decoded.get("url", "")),
            request_payload=req_payload,
            status_code=int(decoded.get("status_code", 200)),
            response_headers=headers,
            response_body=body_text,
        )

    def save(
        self,
        *,
        key: str,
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
            "key": key,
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

        target = self.path_for_key(key)
        target.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self._persist_maps()
        return CassetteEntry(
            key=key,
            method=method.upper(),
            url=clean_url,
            request_payload=scrubbed_payload_dict,
            status_code=status_code,
            response_headers=scrubbed_headers,
            response_body=scrubbed_body,
        )

    def _persist_maps(self) -> None:
        maps_path = self._directory / _SCRUBBER_STATE_FILENAME
        maps_path.write_text(
            json.dumps(self._scrubber.export_maps(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def _load_persisted_maps(self) -> None:
        maps_path = self._directory / _SCRUBBER_STATE_FILENAME
        if not maps_path.exists():
            return
        try:
            decoded: object = json.loads(maps_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if is_str_dict(decoded):
            self._scrubber.load_maps(decoded)
