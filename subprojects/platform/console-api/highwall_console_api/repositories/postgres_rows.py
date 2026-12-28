"""Map PostgreSQL rows onto the public Workbench record contracts."""

from __future__ import annotations

from typing import Any, Mapping

from ..models import (
    ApprovalRecord,
    ApprovalStatus,
    CaseRecord,
    CaseStatus,
    ExecutionStatus,
    ResponseExecutionRecord,
    RiskLevel,
    SavedQuery,
    Severity,
)
from .postgres_sql import _json_value, _timestamp


def _case_from_row(row: Mapping[str, Any]) -> CaseRecord:
    return CaseRecord(
        case_id=str(row["case_id"]),
        tenant_id=str(row["tenant_id"]),
        title=str(row["title"]),
        summary=str(row["summary"]),
        advisory=str(row["advisory"]),
        severity=Severity(str(row["severity"])),
        status=CaseStatus(str(row["status"])),
        owner=str(row["owner"]),
        affected_entity_ids=list(_json_value(row["affected_entity_ids"], [])),
        evidence_count=int(row["evidence_count"]),
        created_at=_timestamp(row["created_at"]),
        updated_at=_timestamp(row["updated_at"]),
        version=int(row["version"]),
    )


def _approval_from_row(row: Mapping[str, Any]) -> ApprovalRecord:
    return ApprovalRecord(
        approval_id=str(row["approval_id"]),
        tenant_id=str(row["tenant_id"]),
        action_type=str(row["action_type"]),
        risk_level=RiskLevel(str(row["risk_level"])),
        target_ids=list(_json_value(row["target_ids"], [])),
        target_values=list(_json_value(row["target_values"], [])),
        reason=str(row["reason"]),
        requested_by=str(row["requested_by"]),
        plan_sha256=str(row["plan_sha256"]),
        status=ApprovalStatus(str(row["status"])),
        created_at=_timestamp(row["created_at"]),
        expires_at=_timestamp(row["expires_at"]),
        decided_at=None if row["decided_at"] is None else _timestamp(row["decided_at"]),
        decided_by=None if row["decided_by"] is None else str(row["decided_by"]),
        decision_comment=None if row["decision_comment"] is None else str(row["decision_comment"]),
        execution_status=ExecutionStatus(str(row["execution_status"])),
        impact_scope=list(_json_value(row["impact_scope"], [])),
        irreversible_risks=list(_json_value(row["irreversible_risks"], [])),
    )


def _query_from_row(row: Mapping[str, Any]) -> SavedQuery:
    return SavedQuery(
        query_id=str(row["query_id"]),
        tenant_id=str(row["tenant_id"]),
        name=str(row["name"]),
        created_by=str(row["created_by"]),
        created_at=_timestamp(row["created_at"]),
        updated_at=_timestamp(row["updated_at"]),
        parameters=dict(_json_value(row["parameters"], {})),
    )


def _response_execution_from_row(row: Mapping[str, Any]) -> ResponseExecutionRecord:
    return ResponseExecutionRecord(
        execution_id=str(row["execution_id"]),
        tenant_id=str(row["tenant_id"]),
        approval_id=str(row["approval_id"]),
        action_type=str(row["action_type"]),
        plan_sha256=str(row["plan_sha256"]),
        status=ExecutionStatus(str(row["status"])),
        attempt=int(row["attempt"]),
        requested_by=str(row["requested_by"]),
        started_at=_timestamp(row["started_at"]),
        updated_at=_timestamp(row["updated_at"]),
        completed_at=None if row["completed_at"] is None else _timestamp(row["completed_at"]),
        result_summary=str(row["result_summary"]),
        error_code=str(row["error_code"]),
    )
