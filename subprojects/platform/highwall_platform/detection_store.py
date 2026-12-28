"""Bounded SQLite persistence for findings and case drafts."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import stat
import threading
from dataclasses import replace
from pathlib import Path
from typing import Iterable

from .campaign import (
    Campaign,
    CampaignTransition,
    CampaignTransitionError,
    validate_campaign_transition,
)
from .detection import CaseDraft, DetectionFinding, DetectionRun
from .jsonutil import JsonValidationError, loads_strict

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class DetectionStoreError(RuntimeError):
    """Raised when detection state cannot be stored safely."""


class DetectionStore:
    """Store findings and case drafts without coupling to the event store."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._check_regular_target(self.path)
        self._lock = threading.Lock()
        try:
            self._connection = sqlite3.connect(
                str(self.path),
                timeout=10,
                isolation_level=None,
                check_same_thread=False,
            )
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.execute("PRAGMA trusted_schema=OFF")
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    status TEXT NOT NULL,
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS findings_tenant_idx "
                "ON findings(tenant_id, status, window_start, finding_id)"
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS case_drafts (
                    case_draft_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS case_drafts_tenant_idx "
                "ON case_drafts(tenant_id, status, window_start, case_draft_id)"
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS detection_checkpoints (
                    tenant_id TEXT PRIMARY KEY,
                    observed_at TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS campaigns (
                    campaign_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS campaigns_tenant_idx "
                "ON campaigns(tenant_id, status, first_seen, campaign_id)"
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS campaign_transitions (
                    transition_id TEXT PRIMARY KEY,
                    campaign_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    from_status TEXT NOT NULL,
                    to_status TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS campaign_transition_idx "
                "ON campaign_transitions(tenant_id, campaign_id, version)"
            )
        except sqlite3.Error as exc:
            raise DetectionStoreError("cannot initialize detection store") from exc

    def put(self, finding: DetectionFinding) -> None:
        self.put_many([finding])

    def put_many(self, findings: Iterable[DetectionFinding]) -> int:
        materialized = list(findings)
        if not materialized:
            return 0
        try:
            with self._lock:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    for finding in materialized:
                        payload = _json_string(finding.to_mapping())
                        self._connection.execute(
                            """
                            INSERT INTO findings(
                                finding_id, tenant_id, rule_id, priority, status,
                                window_start, window_end, payload, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(finding_id) DO UPDATE SET
                                tenant_id = excluded.tenant_id,
                                rule_id = excluded.rule_id,
                                priority = excluded.priority,
                                status = excluded.status,
                                window_start = excluded.window_start,
                                window_end = excluded.window_end,
                                payload = excluded.payload,
                                updated_at = excluded.updated_at
                            """,
                            (
                                finding.finding_id,
                                finding.tenant_id,
                                finding.rule_id,
                                finding.priority,
                                finding.status,
                                finding.window_start,
                                finding.window_end,
                                payload,
                                finding.created_at,
                            ),
                        )
                    self._connection.execute("COMMIT")
                except Exception:
                    self._connection.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise DetectionStoreError("detection finding write failed") from exc
        return len(materialized)

    def put_case_draft(self, draft: CaseDraft) -> None:
        self.put_case_drafts([draft])

    def put_case_drafts(self, drafts: Iterable[CaseDraft]) -> int:
        materialized = list(drafts)
        if not materialized:
            return 0
        try:
            with self._lock:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    for draft in materialized:
                        self._connection.execute(
                            """
                            INSERT INTO case_drafts(
                                case_draft_id, tenant_id, severity, status,
                                window_start, window_end, payload, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(case_draft_id) DO UPDATE SET
                                tenant_id = excluded.tenant_id,
                                severity = excluded.severity,
                                status = excluded.status,
                                window_start = excluded.window_start,
                                window_end = excluded.window_end,
                                payload = excluded.payload,
                                updated_at = excluded.updated_at
                            """,
                            (
                                draft.case_draft_id,
                                draft.tenant_id,
                                draft.severity,
                                draft.status,
                                draft.window_start,
                                draft.window_end,
                                _json_string(draft.to_mapping()),
                                draft.created_at,
                            ),
                        )
                    self._connection.execute("COMMIT")
                except Exception:
                    self._connection.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise DetectionStoreError("case draft write failed") from exc
        return len(materialized)

    def put_run(self, run: DetectionRun) -> None:
        self.put_many(run.findings)
        self.put_case_drafts(run.case_drafts)

    def put_campaigns(self, campaigns: Iterable[Campaign]) -> int:
        materialized = list(campaigns)
        if not materialized:
            return 0
        try:
            with self._lock:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    for campaign in materialized:
                        existing_row = self._connection.execute(
                            "SELECT payload FROM campaigns WHERE campaign_id = ?",
                            (campaign.campaign_id,),
                        ).fetchone()
                        effective = campaign
                        if existing_row is not None:
                            existing = _campaign_from_payload(str(existing_row["payload"]))
                            effective = replace(
                                campaign,
                                status=existing.status,
                                owner=existing.owner,
                                version=existing.version,
                                created_at=existing.created_at,
                                updated_at=existing.updated_at,
                            )
                        self._connection.execute(
                            """
                            INSERT INTO campaigns(
                                campaign_id, tenant_id, severity, status,
                                first_seen, last_seen, payload, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(campaign_id) DO UPDATE SET
                                tenant_id = excluded.tenant_id,
                                severity = excluded.severity,
                                status = excluded.status,
                                first_seen = excluded.first_seen,
                                last_seen = excluded.last_seen,
                                payload = excluded.payload,
                                updated_at = excluded.updated_at
                            """,
                            (
                                effective.campaign_id,
                                effective.tenant_id,
                                effective.severity,
                                effective.status,
                                effective.first_seen,
                                effective.last_seen,
                                _json_string(effective.to_mapping()),
                                effective.updated_at,
                            ),
                        )
                    self._connection.execute("COMMIT")
                except Exception:
                    self._connection.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise DetectionStoreError("campaign write failed") from exc
        return len(materialized)

    def get_checkpoint(self, *, tenant_id: str) -> tuple[str, str] | None:
        _validate_tenant(tenant_id)
        try:
            with self._lock:
                row = self._connection.execute(
                    "SELECT observed_at, event_id FROM detection_checkpoints WHERE tenant_id = ?",
                    (tenant_id,),
                ).fetchone()
            return None if row is None else (str(row["observed_at"]), str(row["event_id"]))
        except sqlite3.Error as exc:
            raise DetectionStoreError("detection checkpoint read failed") from exc

    def set_checkpoint(self, *, tenant_id: str, observed_at: str, event_id: str, updated_at: str) -> None:
        _validate_tenant(tenant_id)
        try:
            with self._lock:
                self._connection.execute(
                    """
                    INSERT INTO detection_checkpoints(tenant_id, observed_at, event_id, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(tenant_id) DO UPDATE SET
                        observed_at = excluded.observed_at,
                        event_id = excluded.event_id,
                        updated_at = excluded.updated_at
                    """,
                    (tenant_id, observed_at, event_id, updated_at),
                )
        except sqlite3.Error as exc:
            raise DetectionStoreError("detection checkpoint write failed") from exc

    def list_findings(
        self,
        *,
        tenant_id: str,
        status: str = "",
        rule_id: str = "",
        limit: int = 500,
    ) -> list[DetectionFinding]:
        _validate_tenant(tenant_id)
        clauses = ["tenant_id = ?"]
        parameters: list[object] = [tenant_id]
        if status:
            clauses.append("status = ?")
            parameters.append(status)
        if rule_id:
            clauses.append("rule_id = ?")
            parameters.append(rule_id)
        parameters.append(max(1, min(limit, 5000)))
        try:
            with self._lock:
                rows = self._connection.execute(
                    "SELECT payload FROM findings WHERE "
                    + " AND ".join(clauses)
                    + " ORDER BY window_start DESC, finding_id DESC LIMIT ?",
                    parameters,
                ).fetchall()
            return [_finding_from_payload(str(row["payload"])) for row in rows]
        except (sqlite3.Error, JsonValidationError, KeyError, TypeError, ValueError) as exc:
            raise DetectionStoreError("finding read failed") from exc

    def list_case_drafts(
        self,
        *,
        tenant_id: str,
        status: str = "",
        limit: int = 500,
    ) -> list[CaseDraft]:
        _validate_tenant(tenant_id)
        clauses = ["tenant_id = ?"]
        parameters: list[object] = [tenant_id]
        if status:
            clauses.append("status = ?")
            parameters.append(status)
        parameters.append(max(1, min(limit, 5000)))
        try:
            with self._lock:
                rows = self._connection.execute(
                    "SELECT payload FROM case_drafts WHERE "
                    + " AND ".join(clauses)
                    + " ORDER BY window_start DESC, case_draft_id DESC LIMIT ?",
                    parameters,
                ).fetchall()
            return [_case_draft_from_payload(str(row["payload"])) for row in rows]
        except (sqlite3.Error, JsonValidationError, KeyError, TypeError, ValueError) as exc:
            raise DetectionStoreError("case draft read failed") from exc

    def get_case_draft(self, draft_id: str, *, tenant_id: str) -> CaseDraft | None:
        _validate_tenant(tenant_id)
        try:
            with self._lock:
                row = self._connection.execute(
                    "SELECT payload FROM case_drafts WHERE tenant_id = ? AND case_draft_id = ?",
                    (tenant_id, draft_id),
                ).fetchone()
            return None if row is None else _case_draft_from_payload(str(row["payload"]))
        except (sqlite3.Error, JsonValidationError, KeyError, TypeError, ValueError) as exc:
            raise DetectionStoreError("case draft read failed") from exc

    def get_finding(self, finding_id: str, *, tenant_id: str) -> DetectionFinding | None:
        _validate_tenant(tenant_id)
        try:
            with self._lock:
                row = self._connection.execute(
                    "SELECT payload FROM findings WHERE tenant_id = ? AND finding_id = ?",
                    (tenant_id, finding_id),
                ).fetchone()
            return None if row is None else _finding_from_payload(str(row["payload"]))
        except (sqlite3.Error, JsonValidationError, KeyError, TypeError, ValueError) as exc:
            raise DetectionStoreError("finding read failed") from exc

    def get_findings(
        self,
        finding_ids: Iterable[str],
        *,
        tenant_id: str,
        limit: int = 500,
    ) -> list[DetectionFinding]:
        _validate_tenant(tenant_id)
        ids = tuple(dict.fromkeys(finding_ids))
        if not ids:
            return []
        if len(ids) > max(1, min(limit, 5000)):
            raise DetectionStoreError("finding ID request exceeds limit")
        placeholders = ",".join("?" for _ in ids)
        try:
            with self._lock:
                rows = self._connection.execute(
                    f"SELECT payload FROM findings WHERE tenant_id = ? AND finding_id IN ({placeholders})",
                    (tenant_id, *ids),
                ).fetchall()
            findings = [_finding_from_payload(str(row["payload"])) for row in rows]
            return sorted(findings, key=lambda item: (item.window_start, item.finding_id))
        except (sqlite3.Error, JsonValidationError, KeyError, TypeError, ValueError) as exc:
            raise DetectionStoreError("finding batch read failed") from exc

    def list_campaigns(
        self,
        *,
        tenant_id: str,
        status: str = "",
        limit: int = 500,
    ) -> list[Campaign]:
        _validate_tenant(tenant_id)
        clauses = ["tenant_id = ?"]
        parameters: list[object] = [tenant_id]
        if status:
            clauses.append("status = ?")
            parameters.append(status)
        parameters.append(max(1, min(limit, 5000)))
        try:
            with self._lock:
                rows = self._connection.execute(
                    "SELECT payload FROM campaigns WHERE "
                    + " AND ".join(clauses)
                    + " ORDER BY first_seen DESC, campaign_id DESC LIMIT ?",
                    parameters,
                ).fetchall()
            return [_campaign_from_payload(str(row["payload"])) for row in rows]
        except (sqlite3.Error, JsonValidationError, KeyError, TypeError, ValueError) as exc:
            raise DetectionStoreError("campaign read failed") from exc

    def get_campaign(self, campaign_id: str, *, tenant_id: str) -> Campaign | None:
        _validate_tenant(tenant_id)
        try:
            with self._lock:
                row = self._connection.execute(
                    "SELECT payload FROM campaigns WHERE tenant_id = ? AND campaign_id = ?",
                    (tenant_id, campaign_id),
                ).fetchone()
            return None if row is None else _campaign_from_payload(str(row["payload"]))
        except (sqlite3.Error, JsonValidationError, KeyError, TypeError, ValueError) as exc:
            raise DetectionStoreError("campaign read failed") from exc

    def transition_campaign(
        self,
        campaign_id: str,
        *,
        tenant_id: str,
        to_status: str,
        expected_version: int,
        actor: str,
        role: str,
        reason: str,
        updated_at: str,
    ) -> tuple[Campaign, CampaignTransition]:
        _validate_tenant(tenant_id)
        if isinstance(expected_version, bool) or expected_version < 1:
            raise CampaignTransitionError("expected version is invalid", code="transition_invalid")
        try:
            with self._lock:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    row = self._connection.execute(
                        "SELECT payload FROM campaigns WHERE tenant_id = ? AND campaign_id = ?",
                        (tenant_id, campaign_id),
                    ).fetchone()
                    if row is None:
                        raise CampaignTransitionError(
                            "campaign does not exist",
                            code="campaign_not_found",
                        )
                    campaign = _campaign_from_payload(str(row["payload"]))
                    if campaign.version != expected_version:
                        raise CampaignTransitionError(
                            "campaign version does not match",
                            code="campaign_version_conflict",
                        )
                    validate_campaign_transition(campaign.status, to_status)
                    transition_id = "campaign_transition_" + hashlib.sha256(
                        json.dumps(
                            {
                                "campaign_id": campaign_id,
                                "tenant_id": tenant_id,
                                "version": campaign.version + 1,
                                "to_status": to_status,
                                "actor": actor,
                                "reason": reason,
                            },
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode("utf-8")
                    ).hexdigest()[:32]
                    transition = CampaignTransition(
                        transition_id=transition_id,
                        campaign_id=campaign_id,
                        tenant_id=tenant_id,
                        from_status=campaign.status,
                        to_status=to_status,
                        actor=actor,
                        role=role,
                        reason=reason,
                        version=campaign.version + 1,
                        created_at=updated_at,
                    )
                    updated = replace(
                        campaign,
                        status=to_status,
                        owner=actor,
                        version=campaign.version + 1,
                        updated_at=updated_at,
                    )
                    self._connection.execute(
                        """
                        UPDATE campaigns
                        SET status = ?, payload = ?, updated_at = ?
                        WHERE tenant_id = ? AND campaign_id = ?
                        """,
                        (
                            updated.status,
                            _json_string(updated.to_mapping()),
                            updated.updated_at,
                            tenant_id,
                            campaign_id,
                        ),
                    )
                    self._connection.execute(
                        """
                        INSERT INTO campaign_transitions(
                            transition_id, campaign_id, tenant_id, from_status,
                            to_status, actor, role, reason, version, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            transition.transition_id,
                            transition.campaign_id,
                            transition.tenant_id,
                            transition.from_status,
                            transition.to_status,
                            transition.actor,
                            transition.role,
                            transition.reason,
                            transition.version,
                            transition.created_at,
                        ),
                    )
                    self._connection.execute("COMMIT")
                    return updated, transition
                except Exception:
                    self._connection.execute("ROLLBACK")
                    raise
        except CampaignTransitionError:
            raise
        except sqlite3.Error as exc:
            raise DetectionStoreError("campaign transition failed") from exc

    def list_campaign_transitions(
        self,
        *,
        tenant_id: str,
        campaign_id: str,
        limit: int = 100,
    ) -> list[CampaignTransition]:
        _validate_tenant(tenant_id)
        try:
            with self._lock:
                rows = self._connection.execute(
                    """
                    SELECT transition_id, campaign_id, tenant_id, from_status,
                           to_status, actor, role, reason, version, created_at
                    FROM campaign_transitions
                    WHERE tenant_id = ? AND campaign_id = ?
                    ORDER BY version DESC LIMIT ?
                    """,
                    (tenant_id, campaign_id, max(1, min(limit, 500))),
                ).fetchall()
            return [
                CampaignTransition(
                    transition_id=str(row["transition_id"]),
                    campaign_id=str(row["campaign_id"]),
                    tenant_id=str(row["tenant_id"]),
                    from_status=str(row["from_status"]),
                    to_status=str(row["to_status"]),
                    actor=str(row["actor"]),
                    role=str(row["role"]),
                    reason=str(row["reason"]),
                    version=int(row["version"]),
                    created_at=str(row["created_at"]),
                )
                for row in rows
            ]
        except sqlite3.Error as exc:
            raise DetectionStoreError("campaign transition read failed") from exc

    def health(self) -> dict[str, object]:
        try:
            with self._lock:
                findings = int(self._connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0])
                drafts = int(self._connection.execute("SELECT COUNT(*) FROM case_drafts").fetchone()[0])
                campaigns = int(self._connection.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0])
            return {
                "status": "ok",
                "findings": findings,
                "case_drafts": drafts,
                "campaigns": campaigns,
                "backend": "sqlite",
            }
        except sqlite3.Error as exc:
            raise DetectionStoreError("detection store health check failed") from exc

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "DetectionStore":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    @staticmethod
    def _check_regular_target(path: Path) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise DetectionStoreError("detection store path cannot be inspected") from exc
        attributes = getattr(info, "st_file_attributes", 0)
        if stat.S_ISLNK(info.st_mode) or attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise DetectionStoreError("detection store path must not be a symbolic link or reparse point")
        if not stat.S_ISREG(info.st_mode):
            raise DetectionStoreError("detection store path must be a regular file")


def _finding_from_payload(payload: str) -> DetectionFinding:
    value = loads_strict(payload)
    if not isinstance(value, dict):
        raise DetectionStoreError("stored finding is not an object")
    return DetectionFinding(
        finding_id=str(value["finding_id"]),
        tenant_id=str(value["tenant_id"]),
        rule_id=str(value["rule_id"]),
        rule_version=int(value["rule_version"]),
        title=str(value["title"]),
        description=str(value["description"]),
        priority=str(value["priority"]),
        tactics=tuple(str(item) for item in value["tactics"]),
        techniques=tuple(str(item) for item in value["techniques"]),
        data_sources=tuple(str(item) for item in value["data_sources"]),
        entity_ids=tuple(str(item) for item in value["entity_ids"]),
        event_ids=tuple(str(item) for item in value["event_ids"]),
        evidence=tuple(
            _evidence_from_mapping(item)
            for item in value["evidence"]
            if isinstance(item, dict)
        ),
        group_key=tuple(str(item) for item in value["group_key"]),
        window_start=str(value["window_start"]),
        window_end=str(value["window_end"]),
        score=int(value["score"]),
        confidence=float(value["confidence"]),
        status=str(value.get("status", "open")),
        created_at=str(value["created_at"]),
    )


def _evidence_from_mapping(value: dict[str, object]):
    from .detection import FindingEvidence

    return FindingEvidence(
        event_id=str(value["event_id"]),
        observed_at=str(value["observed_at"]),
        source_id=str(value["source_id"]),
        event_class=str(value["event_class"]),
    )


def _case_draft_from_payload(payload: str) -> CaseDraft:
    value = loads_strict(payload)
    if not isinstance(value, dict):
        raise DetectionStoreError("stored case draft is not an object")
    return CaseDraft(
        case_draft_id=str(value["case_draft_id"]),
        tenant_id=str(value["tenant_id"]),
        title=str(value["title"]),
        summary=str(value["summary"]),
        severity=str(value["severity"]),
        finding_ids=tuple(str(item) for item in value["finding_ids"]),
        entity_ids=tuple(str(item) for item in value["entity_ids"]),
        window_start=str(value["window_start"]),
        window_end=str(value["window_end"]),
        status=str(value.get("status", "draft")),
        created_at=str(value["created_at"]),
    )


def _campaign_from_payload(payload: str) -> Campaign:
    value = loads_strict(payload)
    if not isinstance(value, dict):
        raise DetectionStoreError("stored campaign is not an object")
    return Campaign(
        campaign_id=str(value["campaign_id"]),
        tenant_id=str(value["tenant_id"]),
        name=str(value["name"]),
        summary=str(value["summary"]),
        severity=str(value["severity"]),
        finding_ids=tuple(str(item) for item in value["finding_ids"]),
        entity_ids=tuple(str(item) for item in value["entity_ids"]),
        techniques=tuple(str(item) for item in value["techniques"]),
        tactics=tuple(str(item) for item in value["tactics"]),
        data_sources=tuple(str(item) for item in value["data_sources"]),
        evidence_event_ids=tuple(str(item) for item in value["evidence_event_ids"]),
        first_seen=str(value["first_seen"]),
        last_seen=str(value["last_seen"]),
        confidence=float(value["confidence"]),
        status=str(value.get("status", "open")),
        owner=str(value.get("owner", "")),
        version=int(value.get("version", 1)),
        created_at=str(value["created_at"]),
        updated_at=str(value.get("updated_at", value["created_at"])),
    )


def _json_string(value: object) -> str:
    import json

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _validate_tenant(value: str) -> None:
    if not isinstance(value, str) or not value or len(value) > 128:
        raise DetectionStoreError("tenant_id must be a non-empty string")


__all__ = ["DetectionStore", "DetectionStoreError"]
