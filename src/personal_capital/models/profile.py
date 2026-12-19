"""User profile, household person, bound device, message/insight, and e-document models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from personal_capital._typing import empty_any_dict
from personal_capital.enums import MessageReadStatus
from personal_capital.models.common import (
    as_dict_list,
    clean_text,
    to_int,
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


def parse_user_profile(sp_data: dict[str, Any]) -> UserProfile:
    """Parse `/profile/getUserProfile` spData."""
    return UserProfile(
        user_guid=clean_text(sp_data.get("userGuid") or sp_data.get("guid")),
        email=clean_text(sp_data.get("email") or sp_data.get("username")),
        first_name=clean_text(sp_data.get("firstName")),
        last_name=clean_text(sp_data.get("lastName")),
        phone=clean_text(sp_data.get("phone") or sp_data.get("phoneNumber")),
        raw=dict(sp_data),
    )


def parse_household_persons(sp_data: dict[str, Any]) -> tuple[HouseholdPerson, ...]:
    """Parse `/person/getPersons` or `/person/getPerson` spData."""
    rows = as_dict_list(sp_data.get("persons"))
    if not rows and (sp_data.get("personId") is not None or sp_data.get("id") is not None):
        rows = [sp_data]
    return tuple(
        HouseholdPerson(
            person_id=clean_text(item.get("personId") or item.get("id"))
            or str(to_int(item.get("personId") or item.get("id"))),
            first_name=clean_text(item.get("firstName") or item.get("name")),
            last_name=clean_text(item.get("lastName")),
            relationship=clean_text(item.get("relationship") or item.get("personType")),
            birth_date=to_optional_date(item.get("birthDate") or item.get("dateOfBirth")),
            raw=dict(item),
        )
        for item in rows
    )


def parse_bound_devices(sp_data: dict[str, Any]) -> tuple[BoundDevice, ...]:
    """Parse `/profile/getBoundDevices` spData."""
    rows = as_dict_list(sp_data.get("devices") or sp_data.get("boundDevices"))
    return tuple(
        BoundDevice(
            device_id=clean_text(item.get("deviceId") or item.get("id"))
            or str(to_int(item.get("deviceId") or item.get("id"))),
            device_name=clean_text(item.get("deviceName") or item.get("name")),
            last_used_at=to_optional_datetime(item.get("lastLoginDate") or item.get("lastUsed")),
            raw=dict(item),
        )
        for item in rows
    )


def parse_user_messages(sp_data: dict[str, Any]) -> tuple[UserMessage, ...]:
    """Parse `/message/getUserMessages` or `/message/getInsights` spData."""
    rows = as_dict_list(
        sp_data.get("messages") or sp_data.get("userMessages") or sp_data.get("insights")
    )
    return tuple(
        UserMessage(
            message_id=clean_text(
                item.get("userMessageId") or item.get("messageId") or item.get("id")
            )
            or str(to_int(item.get("userMessageId") or item.get("id"))),
            title=clean_text(item.get("title") or item.get("subject")),
            summary=clean_text(item.get("summary") or item.get("body") or item.get("message")),
            created_at=to_optional_datetime(item.get("createdDate") or item.get("timestamp")),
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
    rows = as_dict_list(sp_data.get("documents") or sp_data.get("edocuments"))
    return tuple(
        ElectronicDocument(
            document_id=clean_text(item.get("documentId") or item.get("id"))
            or str(to_int(item.get("documentId") or item.get("id"))),
            name=clean_text(item.get("name") or item.get("fileName") or item.get("title")),
            document_type=clean_text(item.get("documentType") or item.get("type")),
            created_at=to_optional_datetime(item.get("createdDate") or item.get("uploadDate")),
            raw=dict(item),
        )
        for item in rows
    )
