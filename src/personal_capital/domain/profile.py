"""Profile, household persons, bound devices, messages, documents, and milestones service."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from personal_capital.domain._validation import (
    call_mapping_mutation,
    encode_non_empty_texts,
    require_enum_member,
    require_iso_date,
    require_non_empty_text,
)
from personal_capital.enums import MessageReadStatus
from personal_capital.models.common import to_id_str
from personal_capital.models.mutations import MutationReceipt, build_mutation_receipt
from personal_capital.models.profile import (
    BoundDevice,
    ElectronicDocument,
    HouseholdPerson,
    UserMessage,
    UserProfile,
    parse_bound_devices,
    parse_edocuments,
    parse_household_persons,
    parse_user_messages,
    parse_user_profile,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from datetime import date

    from personal_capital.rpc import RpcClient


class ProfileService:
    """High-level interface to Empower user profile, household, messages, and vault documents."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def get_user_profile(self) -> UserProfile:
        """Fetch primary user profile (`/profile/getUserProfile`)."""
        env = self._rpc.call("/profile/getUserProfile")
        hdr_guid = to_id_str(env.header.raw, "userGuid") or None
        return parse_user_profile(env.data, header_user_guid=hdr_guid)

    def update_user_profile(self, fields: Mapping[str, Any]) -> MutationReceipt:
        """Update user profile attributes (`/profile/updateUserProfile`)."""
        return call_mapping_mutation(
            self._rpc,
            "/profile/updateUserProfile",
            fields,
            field_name="fields",
        )

    def get_user_preferences(self) -> dict[str, Any]:
        """Fetch account and notification preferences (`/profile/getUserPreferences`)."""
        return self._rpc.call("/profile/getUserPreferences").data

    def update_preferences(self, preferences: Mapping[str, Any]) -> MutationReceipt:
        """Update user preferences (`/profile/updatePreferences`)."""
        return call_mapping_mutation(
            self._rpc,
            "/profile/updatePreferences",
            preferences,
            field_name="preferences",
        )

    def get_ui_preferences(self) -> dict[str, Any]:
        """Fetch dashboard UI preferences (`/profile/getUIPreferences`)."""
        return self._rpc.call("/profile/getUIPreferences").data

    def update_ui_preferences(self, preferences: Mapping[str, Any]) -> MutationReceipt:
        """Update dashboard UI preferences (`/profile/updateUIPreferences`)."""
        return call_mapping_mutation(
            self._rpc,
            "/profile/updateUIPreferences",
            preferences,
            field_name="preferences",
        )

    def list_bound_devices(self) -> tuple[BoundDevice, ...]:
        """Fetch MFA-bound trusted devices (`/profile/getBoundDevices`)."""
        env = self._rpc.call("/profile/getBoundDevices")
        return parse_bound_devices(env.data)

    def unbind_device(self, device_id: str) -> MutationReceipt:
        """Revoke an MFA-bound device (`/profile/unbindDevice`)."""
        clean_id = require_non_empty_text(device_id, field_name="device_id")
        env = self._rpc.call("/profile/unbindDevice", {"deviceId": clean_id})
        return build_mutation_receipt(env)

    def get_advisor_info(self) -> dict[str, Any]:
        """Fetch assigned wealth advisor metadata (`/profile/getAdvisor`)."""
        return self._rpc.call("/profile/getAdvisor").data

    def list_persons(self) -> tuple[HouseholdPerson, ...]:
        """Fetch household member records (`/person/getPersons`)."""
        env = self._rpc.call("/person/getPersons")
        return parse_household_persons(env.data)

    def get_person(self, person_id: str) -> tuple[HouseholdPerson, ...]:
        """Fetch a single household person record (`/person/getPerson`)."""
        clean_id = require_non_empty_text(person_id, field_name="person_id")
        env = self._rpc.call("/person/getPerson", {"personId": clean_id})
        return parse_household_persons(env.data)

    def create_person(
        self,
        *,
        first_name: str,
        last_name: str = "",
        relationship: str = "SPOUSE",
        birth_date: date | None = None,
    ) -> MutationReceipt:
        """Create a household member record (`/person/createPerson`)."""
        clean_first = require_non_empty_text(first_name, field_name="first_name")
        clean_rel = require_non_empty_text(relationship, field_name="relationship")
        payload: dict[str, str] = {
            "firstName": clean_first,
            "relationship": clean_rel,
        }
        if last_name.strip():
            payload["lastName"] = last_name.strip()
        if birth_date is not None:
            payload["birthDate"] = require_iso_date(birth_date, field_name="birth_date")
        env = self._rpc.call("/person/createPerson", payload)
        return build_mutation_receipt(env)

    def update_person(self, person_id: str, fields: Mapping[str, Any]) -> MutationReceipt:
        """Update a household person record (`/person/updatePerson`)."""
        clean_id = require_non_empty_text(person_id, field_name="person_id")
        return call_mapping_mutation(
            self._rpc,
            "/person/updatePerson",
            fields,
            field_name="fields",
            fixed_fields={"personId": clean_id},
        )

    def delete_person(self, person_id: str) -> MutationReceipt:
        """Delete a household person record (`/person/deletePerson`)."""
        clean_id = require_non_empty_text(person_id, field_name="person_id")
        env = self._rpc.call("/person/deletePerson", {"personId": clean_id})
        return build_mutation_receipt(env)

    def get_completeness_meter(self) -> dict[str, Any]:
        """Fetch profile completeness meter (`/completeness/getMeterInfo2`)."""
        return self._rpc.call("/completeness/getMeterInfo2").data

    def list_messages(self) -> tuple[UserMessage, ...]:
        """Fetch user inbox notifications (`/message/getUserMessages`)."""
        env = self._rpc.call("/message/getUserMessages")
        return parse_user_messages(env.data)

    def list_insights(self) -> tuple[UserMessage, ...]:
        """Fetch personalized financial insights (`/message/getInsights`)."""
        env = self._rpc.call("/message/getInsights")
        return parse_user_messages(env.data)

    def update_messages(
        self,
        message_ids: Sequence[str],
        *,
        read_status: MessageReadStatus = MessageReadStatus.VIEWED,
    ) -> MutationReceipt:
        """Mark inbox messages viewed or unread (`/message/updateUserMessages`)."""
        encoded = encode_non_empty_texts(message_ids, field_name="message_ids")
        valid_status = require_enum_member(
            read_status,
            MessageReadStatus,
            field_name="read_status",
        )
        has_viewed = "true" if valid_status == MessageReadStatus.VIEWED else "false"
        env = self._rpc.call(
            "/message/updateUserMessages",
            {"userMessageIds": encoded, "hasViewed": has_viewed},
        )
        return build_mutation_receipt(env)

    def list_edocuments(self) -> tuple[ElectronicDocument, ...]:
        """Fetch vault electronic documents (`/filecabinet/getEdocuments`)."""
        env = self._rpc.call("/filecabinet/getEdocuments")
        return parse_edocuments(env.data)

    def remove_document(self, document_id: str) -> MutationReceipt:
        """Remove a document from the vault (`/filecabinet/removeDocument`)."""
        clean_id = require_non_empty_text(document_id, field_name="document_id")
        env = self._rpc.call("/filecabinet/removeDocument", {"documentId": clean_id})
        return build_mutation_receipt(env)

    def list_milestones(self) -> dict[str, Any]:
        """Fetch user financial milestones (`/milestone/getUserMilestones2`)."""
        return self._rpc.call("/milestone/getUserMilestones2").data

    def update_milestone_status(self, milestone_id: str, *, status: str) -> MutationReceipt:
        """Update a financial milestone status (`/milestone/updateUserMilestoneStatus`)."""
        clean_id = require_non_empty_text(milestone_id, field_name="milestone_id")
        clean_status = require_non_empty_text(status, field_name="status")
        env = self._rpc.call(
            "/milestone/updateUserMilestoneStatus",
            {"userMilestoneId": clean_id, "status": clean_status},
        )
        return build_mutation_receipt(env)

    def list_planning_topics(self) -> dict[str, Any]:
        """Fetch financial planning topics (`/fptopic/getTopics`)."""
        return self._rpc.call("/fptopic/getTopics").data

    def list_delegates(self) -> dict[str, Any]:
        """Fetch household account delegates (`/delegate/getPersonDelegates`)."""
        return self._rpc.call("/delegate/getPersonDelegates").data

    def list_coach_cards(self) -> dict[str, Any]:
        """Fetch personalized dashboard coach cards (`/message/getCoachCards`)."""
        return self._rpc.call("/message/getCoachCards").data
