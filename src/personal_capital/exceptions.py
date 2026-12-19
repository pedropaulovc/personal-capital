"""Structured exception hierarchy for personal_capital."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from personal_capital.enums import CircuitTripReason, EndpointSafety, MutationPolicy


class EmpowerError(Exception):
    """Base exception for all personal_capital errors."""


class EmpowerConfigurationError(EmpowerError):
    """Raised when client configuration violates safety invariants."""


class EmpowerNetworkError(EmpowerError):
    """Raised on transport-level DNS, TLS, socket, or timeout failures."""

    def __init__(self, message: str, *, url: str) -> None:
        super().__init__(message)
        self.url = url


class CloudflareChallengeError(EmpowerError):
    """Raised immediately when Cloudflare WAF challenges or blocks a request."""

    def __init__(
        self,
        message: str,
        *,
        endpoint: str,
        status_code: int,
        ray_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.endpoint = endpoint
        self.status_code = status_code
        self.ray_id = ray_id


class RateLimitError(EmpowerError):
    """Raised immediately when Empower or its CDN returns HTTP 429."""

    def __init__(
        self,
        message: str,
        *,
        endpoint: str,
        status_code: int = 429,
        retry_after_seconds: float | None = None,
    ) -> None:
        super().__init__(message)
        self.endpoint = endpoint
        self.status_code = status_code
        self.retry_after_seconds = retry_after_seconds


class CircuitOpenError(EmpowerError):
    """Raised when the persistent anti-bot circuit breaker is open and blocking traffic."""

    def __init__(
        self,
        message: str,
        *,
        reason: CircuitTripReason,
        endpoint: str,
        tripped_at_epoch: float,
        cooldown_until_epoch: float,
        ray_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.endpoint = endpoint
        self.tripped_at_epoch = tripped_at_epoch
        self.cooldown_until_epoch = cooldown_until_epoch
        self.ray_id = ray_id


class MutationBlockedError(EmpowerError):
    """Raised when an RPC endpoint is blocked by EndpointSafety or MutationPolicy."""

    def __init__(
        self,
        message: str,
        *,
        endpoint: str,
        safety: EndpointSafety,
        policy: MutationPolicy,
    ) -> None:
        super().__init__(message)
        self.endpoint = endpoint
        self.safety = safety
        self.policy = policy


class CassetteMissError(EmpowerError):
    """Raised in REPLAY_ONLY mode when no recorded fixture matches the request."""

    def __init__(self, message: str, *, key: str) -> None:
        super().__init__(message)
        self.key = key


class EmpowerAuthError(EmpowerError):
    """Base exception for authentication, MFA, and session lifecycle failures."""


class InvalidAuthTransitionError(EmpowerAuthError):
    """Raised when an authentication step is invoked out of sequence."""


class SessionExpiredError(EmpowerAuthError):
    """Raised when Empower rejects an expired or unauthenticated session (e.g. code 201)."""

    def __init__(
        self,
        message: str,
        *,
        endpoint: str,
        code: int | str | None = None,
    ) -> None:
        super().__init__(message)
        self.endpoint = endpoint
        self.code = code


class AccountMigratedError(EmpowerAuthError):
    """Raised when an endpoint reports code 920 migration to the unified Empower platform."""

    def __init__(
        self,
        message: str,
        *,
        destination_url: str | None = None,
    ) -> None:
        super().__init__(message)
        self.destination_url = destination_url


class TwoFactorRequiredError(EmpowerAuthError):
    """Signal raised when device verification via SMS MFA is required before completion."""


class InteractivePromptRequiredError(EmpowerAuthError):
    """Raised when credentials or an SMS code are required under NON_INTERACTIVE policy."""


class LoginRejectedError(EmpowerAuthError):
    """Raised when Empower explicitly rejects credentials (never retried automatically)."""

    def __init__(
        self,
        message: str,
        *,
        errors: tuple[dict[str, Any], ...] = (),
        destination_url: str | None = None,
    ) -> None:
        super().__init__(message)
        self.errors = errors
        self.destination_url = destination_url


class EmpowerRpcError(EmpowerError):
    """Raised when Empower returns HTTP 200 with spHeader.success == False or malformed JSON."""

    def __init__(
        self,
        message: str,
        *,
        endpoint: str,
        code: int | str | None = None,
        sp_header: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.endpoint = endpoint
        self.code = code
        self.sp_header = sp_header or {}
