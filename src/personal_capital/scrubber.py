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
from personal_capital.telemetry import redact_text

if TYPE_CHECKING:
    from pathlib import Path

_SECRET_TOKEN_FIELDS: frozenset[str] = frozenset(
    {
        "csrf",
        "x-csrf",
        "idtoken",
        "cookie",
        "set-cookie",
        "authorization",
        "passwd",
        "password",
        "code",
        "devicefingerprint",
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


def _norm(field: str) -> str:
    return field.strip().lower().replace("-", "").replace("_", "")


class FixtureScrubber:
    """Stateful pseudonymous scrubber mapping real upstream IDs to stable synthetic IDs."""

    def __init__(self) -> None:
        self._account_id_map: dict[str, int] = {}
        self._txn_id_map: dict[str, int] = {}
        self._person_id_map: dict[str, str] = {}

    def scrub_value(self, value: Any, *, field_name: str = "") -> Any:
        """Recursively scrub a decoded JSON value or header map."""
        norm_field = _norm(field_name)

        if value is None or isinstance(value, bool):
            return value

        if norm_field in _SECRET_TOKEN_FIELDS:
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
            return [self.scrub_value(item, field_name=field_name) for item in value]

        if isinstance(value, str):
            return self._scrub_string(value, norm_field=norm_field)

        return value

    def _scrub_dict(self, mapping: dict[str, Any], *, parent_field: str) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for raw_key, raw_val in mapping.items():
            key_str = str(raw_key)
            if parent_field == "balances":
                mapped_key = self._scrub_balance_map_key(key_str)
                result[mapped_key] = self.scrub_value(raw_val, field_name=mapped_key)
                continue
            result[key_str] = self.scrub_value(raw_val, field_name=key_str)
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
        existing = table.get(raw_id)
        if existing is not None:
            return existing
        assigned = base + len(table) + 1
        table[raw_id] = assigned
        return assigned

    def _map_person_id(self, raw_id: str) -> str:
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
    """Compute a deterministic lookup key ignoring volatile auth fields (csrf, change ID)."""
    stable_payload: dict[str, Any] = {}
    if payload is not None:
        for k, v in sorted(payload.items()):
            if _norm(k) in ("csrf", "lastserverchangeid", "apiclient"):
                continue
            stable_payload[k] = v
    digest_source = json.dumps(
        {"method": method.upper(), "url": url, "payload": stable_payload},
        sort_keys=True,
        separators=(",", ":"),
    )
    short_hash = hashlib.sha256(digest_source.encode("utf-8")).hexdigest()[:12]
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", url.split("://")[-1]).strip("_")
    return f"{method.upper()}_{slug}_{short_hash}"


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

    def path_for_key(self, key: str) -> Path:
        return self._directory / f"{key}.json"

    def load(self, key: str) -> CassetteEntry | None:
        target = self.path_for_key(key)
        if not target.exists():
            return None
        raw: dict[str, Any] = json.loads(target.read_text(encoding="utf-8"))
        response_json = raw.get("response_json")
        body_text = (
            json.dumps(response_json)
            if response_json is not None
            else str(raw.get("response_body", ""))
        )
        headers_raw = raw.get("response_headers")
        headers = {k: str(v) for k, v in headers_raw.items()} if is_str_dict(headers_raw) else {}
        req_raw = raw.get("request_payload")
        req_payload: dict[str, Any] = dict(req_raw) if is_str_dict(req_raw) else {}
        return CassetteEntry(
            key=str(raw.get("key", key)),
            method=str(raw.get("method", "POST")),
            url=str(raw.get("url", "")),
            request_payload=req_payload,
            status_code=int(raw.get("status_code", 200)),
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
        scrubbed_req = self._scrubber.scrub_value(request_payload or {})
        scrubbed_headers: dict[str, str] = {}
        for h_key, h_val in response_headers.items():
            if _norm(h_key) in ("setcookie", "cf-ray", "cfray"):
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
            "url": url,
            "request_payload": scrubbed_req,
            "status_code": status_code,
            "response_headers": scrubbed_headers,
        }
        if response_json is not None:
            record["response_json"] = response_json
        if response_json is None:
            record["response_body"] = scrubbed_body

        target = self.path_for_key(key)
        target.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        scrubbed_payload_dict: dict[str, Any] = (
            dict(scrubbed_req) if is_str_dict(scrubbed_req) else {}
        )
        return CassetteEntry(
            key=key,
            method=method.upper(),
            url=url,
            request_payload=scrubbed_payload_dict,
            status_code=status_code,
            response_headers=scrubbed_headers,
            response_body=scrubbed_body,
        )
