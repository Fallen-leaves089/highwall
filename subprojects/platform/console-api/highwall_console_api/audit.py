"""Append-only audit log.

The console API records an audit entry for every state changing or security
relevant operation. Entries are immutable, contain no secret material and
are only readable by administrators.
"""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass

from .models import utc_now
from .redaction import redact_text


class AuditEntry:
    """A single audit record."""

    __slots__ = (
        "audit_id",
        "request_id",
        "actor",
        "role",
        "action",
        "scope",
        "object_id",
        "old_summary",
        "new_summary",
        "result",
        "created_at",
    )

    def __init__(
        self,
        *,
        request_id: str,
        actor: str,
        role: str,
        action: str,
        scope: str,
        object_id: str,
        old_summary: str,
        new_summary: str,
        result: str,
        created_at: str,
        audit_id: str,
    ) -> None:
        self.audit_id = audit_id
        self.request_id = request_id
        self.actor = actor
        self.role = role
        self.action = action
        self.scope = scope
        self.object_id = object_id
        self.old_summary = old_summary
        self.new_summary = new_summary
        self.result = result
        self.created_at = created_at

    def to_dict(self) -> dict[str, str]:
        return {
            "audit_id": self.audit_id,
            "request_id": self.request_id,
            "actor": self.actor,
            "role": self.role,
            "action": self.action,
            "scope": self.scope,
            "object_id": self.object_id,
            "old_summary": self.old_summary,
            "new_summary": self.new_summary,
            "result": self.result,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class AuditIntent:
    """A request-scoped audit event waiting to be persisted."""

    request_id: str
    actor: str
    role: str
    action: str
    scope: str
    object_id: str = ""
    old_summary: str = ""
    new_summary: str = ""
    result: str = "success"


def build_audit_entry(intent: AuditIntent) -> AuditEntry:
    """Create the immutable, redacted representation stored by any backend."""

    return AuditEntry(
        audit_id="aud_" + secrets.token_hex(8),
        request_id=intent.request_id,
        actor=redact_text(intent.actor),
        role=intent.role,
        action=intent.action,
        scope=intent.scope,
        object_id=redact_text(intent.object_id),
        old_summary=redact_text(intent.old_summary),
        new_summary=redact_text(intent.new_summary),
        result=intent.result,
        created_at=utc_now(),
    )


class AuditLog:
    """Thread-safe in-memory audit log.

    v0.1 keeps the audit log in memory on purpose: the workbench must start
    without a database. The interface is deliberately narrow so a durable
    store can replace it later without touching the API layer.
    """

    def __init__(self, max_entries: int = 5000) -> None:
        self._entries: list[AuditEntry] = []
        self._lock = threading.Lock()
        self._max_entries = max_entries

    def record(
        self,
        *,
        request_id: str,
        actor: str,
        role: str,
        action: str,
        scope: str,
        object_id: str = "",
        old_summary: str = "",
        new_summary: str = "",
        result: str = "success",
    ) -> AuditEntry:
        return self.record_intent(
            AuditIntent(
                request_id=request_id,
                actor=actor,
                role=role,
                action=action,
                scope=scope,
                object_id=object_id,
                old_summary=old_summary,
                new_summary=new_summary,
                result=result,
            )
        )

    def record_intent(self, intent: AuditIntent) -> AuditEntry:
        """Persist a pre-built audit intent."""

        entry = build_audit_entry(intent)
        with self._lock:
            self._entries.append(entry)
            if len(self._entries) > self._max_entries:
                del self._entries[: len(self._entries) - self._max_entries]
        return entry

    def list(self, *, scope: str = "", object_id: str = "", limit: int = 100) -> list[AuditEntry]:
        with self._lock:
            entries = list(self._entries)
        if scope:
            entries = [entry for entry in entries if entry.scope == scope]
        if object_id:
            entries = [entry for entry in entries if entry.object_id == object_id]
        entries.reverse()
        return entries[: max(1, limit)]

    def ensure_available(self) -> None:
        """In-memory audit storage is always available."""

        return None
