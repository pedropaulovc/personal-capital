"""Table-driven authentication state machine for Empower multi-step login lifecycles."""

from __future__ import annotations

from personal_capital.enums import AuthPhase
from personal_capital.exceptions import InvalidAuthTransitionError

_ALLOWED_TRANSITIONS: dict[AuthPhase, frozenset[AuthPhase]] = {
    AuthPhase.UNAUTHENTICATED: frozenset(
        {
            AuthPhase.CSRF_ACQUIRED,
            AuthPhase.TOKEN_ISSUED,
            AuthPhase.SESSION_AUTHENTICATED,
            AuthPhase.REJECTED,
        }
    ),
    AuthPhase.CSRF_ACQUIRED: frozenset(
        {
            AuthPhase.USER_IDENTIFIED,
            AuthPhase.SESSION_AUTHENTICATED,
            AuthPhase.REJECTED,
        }
    ),
    AuthPhase.USER_IDENTIFIED: frozenset(
        {
            AuthPhase.CHALLENGE_SENT,
            AuthPhase.SESSION_AUTHENTICATED,
            AuthPhase.REJECTED,
        }
    ),
    AuthPhase.TOKEN_ISSUED: frozenset(
        {
            AuthPhase.CHALLENGE_SENT,
            AuthPhase.SESSION_AUTHENTICATED,
            AuthPhase.REJECTED,
        }
    ),
    AuthPhase.CHALLENGE_SENT: frozenset(
        {
            AuthPhase.MFA_VERIFIED,
            AuthPhase.SESSION_AUTHENTICATED,
            AuthPhase.REJECTED,
        }
    ),
    AuthPhase.MFA_VERIFIED: frozenset(
        {
            AuthPhase.SESSION_AUTHENTICATED,
            AuthPhase.REJECTED,
        }
    ),
    AuthPhase.SESSION_AUTHENTICATED: frozenset(
        {
            AuthPhase.SESSION_AUTHENTICATED,
            AuthPhase.SESSION_EXPIRED,
            AuthPhase.UNAUTHENTICATED,
        }
    ),
    AuthPhase.SESSION_EXPIRED: frozenset(
        {
            AuthPhase.UNAUTHENTICATED,
            AuthPhase.CSRF_ACQUIRED,
            AuthPhase.TOKEN_ISSUED,
            AuthPhase.SESSION_AUTHENTICATED,
            AuthPhase.REJECTED,
        }
    ),
    AuthPhase.REJECTED: frozenset(
        {
            AuthPhase.UNAUTHENTICATED,
        }
    ),
}


class AuthStateMachine:
    """Enforces valid step ordering across browser-import, MYERIRA, and legacy auth flows."""

    def __init__(self, initial: AuthPhase = AuthPhase.UNAUTHENTICATED) -> None:
        self._phase = initial

    @property
    def phase(self) -> AuthPhase:
        return self._phase

    def transition(self, target: AuthPhase) -> AuthPhase:
        """Advance to `target` if permitted by the transition table, else raise."""
        allowed = _ALLOWED_TRANSITIONS.get(self._phase, frozenset())
        if target not in allowed:
            raise InvalidAuthTransitionError(
                f"Illegal authentication state transition: {self._phase.value} -> {target.value}"
            )
        self._phase = target
        return self._phase

    def require_phase(self, *expected: AuthPhase, action: str) -> None:
        """Assert the state machine currently sits in one of `expected` phases."""
        if self._phase in expected:
            return
        allowed_names = ", ".join(p.value for p in expected)
        raise InvalidAuthTransitionError(
            f"Cannot execute {action} while in phase {self._phase.value} "
            f"(expected one of: {allowed_names})."
        )

    def reset(self) -> None:
        """Return state machine to UNAUTHENTICATED."""
        self._phase = AuthPhase.UNAUTHENTICATED
