"""Profile, household persons, bound devices, messages, documents, and milestones service."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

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
    from personal_capital.rpc import RpcClient


class ProfileService:
    """High-level interface to Empower user profile, household, messages, and vault documents."""

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc

    def get_user_profile(self) -> UserProfile:
        """Fetch primary user profile (`/profile/getUserProfile`)."""
        env = self._rpc.call("/profile/getUserProfile")
        return parse_user_profile(env.data)

    def get_user_preferences(self) -> dict[str, Any]:
        """Fetch account and notification preferences (`/profile/getUserPreferences`)."""
        return self._rpc.call("/profile/getUserPreferences").data

    def get_ui_preferences(self) -> dict[str, Any]:
        """Fetch dashboard UI preferences (`/profile/getUIPreferences`)."""
        return self._rpc.call("/profile/getUIPreferences").data

    def list_bound_devices(self) -> tuple[BoundDevice, ...]:
        """Fetch MFA-bound trusted devices (`/profile/getBoundDevices`)."""
        env = self._rpc.call("/profile/getBoundDevices")
        return parse_bound_devices(env.data)

    def get_advisor_info(self) -> dict[str, Any]:
        """Fetch assigned wealth advisor metadata (`/profile/getAdvisor`)."""
        return self._rpc.call("/profile/getAdvisor").data

    def list_persons(self) -> tuple[HouseholdPerson, ...]:
        """Fetch household member records (`/person/getPersons`)."""
        env = self._rpc.call("/person/getPersons")
        return parse_household_persons(env.data)

    def get_person(self, person_id: str) -> tuple[HouseholdPerson, ...]:
        """Fetch a single household person record (`/person/getPerson`)."""
        env = self._rpc.call("/person/getPerson", {"personId": person_id.strip()})
        return parse_household_persons(env.data)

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

    def list_edocuments(self) -> tuple[ElectronicDocument, ...]:
        """Fetch vault electronic documents (`/filecabinet/getEdocuments`)."""
        env = self._rpc.call("/filecabinet/getEdocuments")
        return parse_edocuments(env.data)

    def list_milestones(self) -> dict[str, Any]:
        """Fetch user financial milestones (`/milestone/getUserMilestones2`)."""
        return self._rpc.call("/milestone/getUserMilestones2").data

    def list_planning_topics(self) -> dict[str, Any]:
        """Fetch financial planning topics (`/fptopic/getTopics`)."""
        return self._rpc.call("/fptopic/getTopics").data
