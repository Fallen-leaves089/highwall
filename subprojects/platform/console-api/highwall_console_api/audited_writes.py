"""Coordinates business writes with audit persistence.

Routers describe what changed and which audit intents describe it. This module
owns the deployment policy for how those two writes are combined.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import TypeVar

from .audit import AuditIntent, AuditLog
from .repositories.base import AuditCapableRepository

ResultT = TypeVar("ResultT")
AuditFactory = Callable[..., AuditIntent]


class AuditedWrites:
    """Run a state-changing operation with the repository's audit capability."""

    def __init__(self, repository: AuditCapableRepository, audit: AuditLog) -> None:
        self._repository = repository
        self._audit = audit

    def run(
        self,
        *,
        write: Callable[[AuditFactory | None], ResultT],
        audit_factory: AuditFactory,
        success_intents: Callable[[ResultT], Iterable[AuditIntent]],
        error_intent: Callable[[Exception], AuditIntent | None] | None = None,
    ) -> ResultT:
        """Execute one write without exposing transaction policy to the caller.

        Repositories with atomic auditing receive the audit factory and commit
        both writes together. Other repositories require the audit log to be
        available first, then persist the success or refusal intent after the
        business operation.
        """

        if bool(getattr(self._repository, "supports_atomic_audit", False)):
            return write(audit_factory)

        self._audit.ensure_available()
        try:
            result = write(None)
        except Exception as exc:
            if error_intent is not None:
                intent = error_intent(exc)
                if intent is not None:
                    self._audit.record_intent(intent)
            raise

        for intent in success_intents(result):
            self._audit.record_intent(intent)
        return result

    def record_refusal(self, intent: AuditIntent) -> None:
        """Persist a refusal that was decided before any business write.

        A refusal that is raised before the repository call has no transaction
        to join, so the audit entry is written to the audit log on its own.
        The audit storage has to be available first, exactly like a business
        write without atomic audit support.
        """

        self._audit.ensure_available()
        self._audit.record_intent(intent)
