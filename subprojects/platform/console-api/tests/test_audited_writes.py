"""Audit and business-write coordination tests."""

from __future__ import annotations

import unittest

from highwall_console_api.audit import AuditEntry, AuditIntent, AuditLog
from highwall_console_api.audited_writes import AuditedWrites


class RecordingAudit(AuditLog):
    def __init__(self) -> None:
        super().__init__()
        self.events: list[str] = []

    def ensure_available(self) -> None:
        self.events.append("ensure")

    def record_intent(self, intent: AuditIntent) -> AuditEntry:
        self.events.append(f"record:{intent.action}:{intent.result}")
        return super().record_intent(intent)


class StubRepository:
    def __init__(self, *, atomic: bool) -> None:
        self.supports_atomic_audit = atomic


class UnavailableAudit(AuditLog):
    def ensure_available(self) -> None:
        raise RuntimeError("audit unavailable")


def intent(action: str, result: str = "success") -> AuditIntent:
    return AuditIntent(
        request_id="req-test",
        actor="analyst",
        role="analyst",
        action=action,
        scope="test",
        result=result,
    )


class AuditedWritesTests(unittest.TestCase):
    def _coordinator(self, *, atomic: bool) -> tuple[AuditedWrites, RecordingAudit]:
        audit = RecordingAudit()
        repository = StubRepository(atomic=atomic)
        return AuditedWrites(repository, audit), audit

    def test_atomic_repository_receives_the_factory(self) -> None:
        writes, audit = self._coordinator(atomic=True)
        events: list[str] = []

        def write(factory: object) -> int:
            events.append("write")
            if not callable(factory):
                self.fail("atomic write did not receive an audit factory")
            events.append(factory("case.created").action)
            return 7

        result = writes.run(
            write=write,
            audit_factory=lambda action: intent(action),
            success_intents=lambda _: (intent("should-not-record"),),
        )

        self.assertEqual(result, 7)
        self.assertEqual(events, ["write", "case.created"])
        self.assertEqual(audit.events, [])

    def test_sequential_repository_checks_audit_then_records_success(self) -> None:
        writes, audit = self._coordinator(atomic=False)
        events = audit.events

        def write(factory: object) -> int:
            self.assertIsNone(factory)
            events.append("write")
            return 9

        result = writes.run(
            write=write,
            audit_factory=lambda action: intent(action),
            success_intents=lambda _: (intent("case.updated"),),
        )

        self.assertEqual(result, 9)
        self.assertEqual(events, ["ensure", "write", "record:case.updated:success"])

    def test_sequential_failure_records_only_the_error_intent(self) -> None:
        writes, audit = self._coordinator(atomic=False)

        def write(_factory: object) -> int:
            audit.events.append("write")
            raise ValueError("business failure")

        with self.assertRaisesRegex(ValueError, "business failure"):
            writes.run(
                write=write,
                audit_factory=lambda action: intent(action),
                success_intents=lambda _: (intent("should-not-record"),),
                error_intent=lambda _exc: intent("approval.refused", "denied"),
            )

        self.assertEqual(
            audit.events,
            ["ensure", "write", "record:approval.refused:denied"],
        )

    def test_atomic_failure_does_not_write_a_second_audit_entry(self) -> None:
        writes, audit = self._coordinator(atomic=True)

        def write(factory: object) -> int:
            self.assertTrue(callable(factory))
            raise ValueError("atomic failure")

        with self.assertRaisesRegex(ValueError, "atomic failure"):
            writes.run(
                write=write,
                audit_factory=lambda action: intent(action),
                success_intents=lambda _: (intent("should-not-record"),),
                error_intent=lambda _exc: intent("should-not-record", "denied"),
            )

        self.assertEqual(audit.events, [])

    def test_sequential_write_stops_when_audit_is_unavailable(self) -> None:
        writes = AuditedWrites(
            StubRepository(atomic=False),
            UnavailableAudit(),
        )
        called = False

        def write(_factory: object) -> int:
            nonlocal called
            called = True
            return 1

        with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
            writes.run(
                write=write,
                audit_factory=lambda action: intent(action),
                success_intents=lambda _: (intent("should-not-record"),),
            )

        self.assertFalse(called)


if __name__ == "__main__":
    unittest.main()
