"""User profile, household person, bound device, message/insight, and e-document models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict, is_str_dict
from personal_capital.enums import MessageReadStatus
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    first_dict_list,
    first_present,
    to_id_str,
    to_optional_date,
    to_optional_datetime,
)

if TYPE_CHECKING:
    from datetime import date, datetime


@dataclass(frozen=True, slots=True)
class UserProfile:
    """User account profile from `/profile/getUserProfile`."""

    user_guid: str
    email: str
    first_name: str
    last_name: str
    phone: str
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class HouseholdPerson:
    """Household person entry from `/person/getPersons` or `/person/getPerson`."""

    person_id: str
    first_name: str
    last_name: str
    relationship: str
    birth_date: date | None
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class BoundDevice:
    """Trusted MFA-bound device from `/profile/getBoundDevices`."""

    device_id: str
    device_name: str
    last_used_at: datetime | None
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class UserMessage:
    """Inbox notification or insight from `/message/getUserMessages` or `/message/getInsights`."""

    message_id: str
    title: str
    summary: str
    created_at: datetime | None
    read_status: MessageReadStatus
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


@dataclass(frozen=True, slots=True)
class ElectronicDocument:
    """Vault e-document metadata from `/filecabinet/getEdocuments`."""

    document_id: str
    name: str
    document_type: str
    created_at: datetime | None
    raw: dict[str, Any] = field(default_factory=empty_any_dict)


def _extract_contact_value(
    contacts: list[dict[str, Any]],
    contact_types: tuple[str, ...],
) -> str:
    targets = {t.upper() for t in contact_types}
    fallback = ""
    for item in contacts:
        if clean_text(item.get("type")).upper() not in targets:
            continue
        val = clean_text(item.get("value")) or to_id_str(item, "value")
        if not val:
            continue
        if item.get("primary") is True:
            return val
        if not fallback:
            fallback = val
    return fallback


def parse_user_profile(
    sp_data: dict[str, Any],
    *,
    header_user_guid: str | None = None,
) -> UserProfile:
    """Parse `/profile/getUserProfile` spData (including nested `realName` and `contacts`)."""
    raw_real_name = sp_data.get("realName")
    real_name = raw_real_name if is_str_dict(raw_real_name) else {}
    contacts = as_dict_list(sp_data.get("contacts"))

    user_guid = to_id_str(sp_data, "userGuid", "guid") or clean_text(header_user_guid)
    email = (
        clean_text(sp_data.get("email"))
        or _extract_contact_value(contacts, ("EMAIL",))
        or clean_text(sp_data.get("username"))
    )
    first_name = clean_text(sp_data.get("firstName")) or clean_text(real_name.get("firstName"))
    last_name = clean_text(sp_data.get("lastName")) or clean_text(real_name.get("lastName"))
    phone = clean_text(first_present(sp_data, "phone", "phoneNumber")) or _extract_contact_value(
        contacts, ("PHONE", "MOBILE", "SMS")
    )
    return UserProfile(
        user_guid=user_guid,
        email=email,
        first_name=first_name,
        last_name=last_name,
        phone=phone,
        raw=dict(sp_data),
    )


def parse_household_persons(sp_data: dict[str, Any]) -> tuple[HouseholdPerson, ...]:
    """Parse `/person/getPersons` or `/person/getPerson` spData."""
    rows = first_dict_list(sp_data, "persons", "householdPersons")
    if not rows and first_present(sp_data, "personId", "id") is not None:
        rows = [sp_data]
    return tuple(
        HouseholdPerson(
            person_id=to_id_str(item, "personId", "id"),
            first_name=clean_text(first_present(item, "firstName", "name")),
            last_name=clean_text(item.get("lastName")),
            relationship=clean_text(first_present(item, "relationship", "personType")),
            birth_date=to_optional_date(first_present(item, "birthDate", "dateOfBirth")),
            raw=dict(item),
        )
        for item in rows
    )


def _first_valid_datetime(item: dict[str, Any], *keys: str) -> datetime | None:
    for key in keys:
        parsed = to_optional_datetime(item.get(key))
        if parsed is not None:
            return parsed
    return None


def parse_bound_devices(sp_data: dict[str, Any]) -> tuple[BoundDevice, ...]:
    """Parse `/profile/getBoundDevices` or `/profile/getUserProfile` device entries."""
    rows = first_dict_list(sp_data, "devices", "boundDevices")
    return tuple(
        BoundDevice(
            device_id=to_id_str(item, "deviceId", "id"),
            device_name=clean_text(first_present(item, "deviceName", "name")),
            last_used_at=_first_valid_datetime(item, "lastLoginDate", "lastLogin", "lastUsed"),
            raw=dict(item),
        )
        for item in rows
    )


def parse_user_messages(sp_data: dict[str, Any]) -> tuple[UserMessage, ...]:
    """Parse `/message/getUserMessages` or `/message/getInsights` spData."""
    rows = first_dict_list(sp_data, "messages", "userMessages", "insights")
    return tuple(
        UserMessage(
            message_id=to_id_str(item, "userMessageId", "messageId", "id"),
            title=clean_text(first_present(item, "title", "subject")),
            summary=clean_text(first_present(item, "summary", "body", "message")),
            created_at=to_optional_datetime(first_present(item, "createdDate", "timestamp")),
            read_status=(
                MessageReadStatus.VIEWED
                if item.get("hasViewed") is True or item.get("isRead") is True
                else MessageReadStatus.UNREAD
            ),
            raw=dict(item),
        )
        for item in rows
    )


def parse_edocuments(sp_data: dict[str, Any]) -> tuple[ElectronicDocument, ...]:
    """Parse `/filecabinet/getEdocuments` spData."""
    rows = first_dict_list(sp_data, "documents", "edocuments")
    return tuple(
        ElectronicDocument(
            document_id=to_id_str(item, "documentId", "id"),
            name=clean_text(first_present(item, "name", "fileName", "title")),
            document_type=clean_text(first_present(item, "documentType", "type")),
            created_at=to_optional_datetime(first_present(item, "createdDate", "uploadDate")),
            raw=dict(item),
        )
        for item in rows
    )
