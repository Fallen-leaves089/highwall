"""Declarative catalog and policy validation for typed response plans."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .models import ApprovalRecord

_RISK_ORDER = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}


@dataclass(frozen=True)
class ActionDefinition:
    action_type: str
    title: str
    description: str
    risk_level: str
    target_prefixes: tuple[str, ...]
    target_type: str
    max_targets: int
    max_ttl_seconds: int
    reversible: bool
    rollback_action: str
    approval_roles: tuple[str, ...]
    execution_roles: tuple[str, ...]

    def to_mapping(self) -> dict[str, Any]:
        return {
            "action_type": self.action_type,
            "title": self.title,
            "description": self.description,
            "risk_level": self.risk_level,
            "target_prefixes": list(self.target_prefixes),
            "target_type": self.target_type,
            "max_targets": self.max_targets,
            "max_ttl_seconds": self.max_ttl_seconds,
            "reversible": self.reversible,
            "rollback_action": self.rollback_action or None,
            "approval_roles": list(self.approval_roles),
            "execution_roles": list(self.execution_roles),
        }


ACTION_CATALOG: tuple[ActionDefinition, ...] = (
    ActionDefinition(
        action_type="quarantine_endpoint",
        title="Quarantine endpoint",
        description="Isolate a managed endpoint from normal network segments.",
        risk_level="R2",
        target_prefixes=("device-",),
        target_type="device",
        max_targets=8,
        max_ttl_seconds=30 * 86400,
        reversible=True,
        rollback_action="release_endpoint",
        approval_roles=("responder", "admin"),
        execution_roles=("responder", "admin"),
    ),
    ActionDefinition(
        action_type="rotate_service_credential",
        title="Rotate service credential",
        description="Invalidate and replace a service account credential.",
        risk_level="R1",
        target_prefixes=("user-",),
        target_type="service_account",
        max_targets=4,
        max_ttl_seconds=30 * 86400,
        reversible=False,
        rollback_action="",
        approval_roles=("responder", "admin"),
        execution_roles=("responder", "admin"),
    ),
    ActionDefinition(
        action_type="revoke_active_session",
        title="Revoke active sessions",
        description="Invalidate active sessions for an identity.",
        risk_level="R1",
        target_prefixes=("user-",),
        target_type="identity",
        max_targets=32,
        max_ttl_seconds=30 * 86400,
        reversible=False,
        rollback_action="",
        approval_roles=("responder", "admin"),
        execution_roles=("responder", "admin"),
    ),
)

_CATALOG = {definition.action_type: definition for definition in ACTION_CATALOG}


def action_definition(action_type: str) -> ActionDefinition | None:
    return _CATALOG.get(action_type)


def validate_approval_policy(approval: ApprovalRecord) -> dict[str, Any]:
    """Return a deterministic policy report without mutating the plan."""

    violations: list[dict[str, str]] = []
    definition = _CATALOG.get(approval.action_type)
    if definition is None:
        violations.append(
            _violation(
                "unknown_action",
                "action_type",
                "The action type is not present in the response action catalog.",
            )
        )
        return _report(approval, None, violations)
    if _RISK_ORDER[approval.risk_level.value] < _RISK_ORDER[definition.risk_level]:
        violations.append(
            _violation(
                "risk_level_below_minimum",
                "risk_level",
                f"{approval.action_type} requires at least {definition.risk_level}.",
            )
        )
    if not approval.target_ids:
        violations.append(_violation("missing_targets", "target_ids", "At least one target is required."))
    if len(approval.target_ids) > definition.max_targets:
        violations.append(
            _violation(
                "too_many_targets",
                "target_ids",
                f"At most {definition.max_targets} targets are allowed.",
            )
        )
    for target in approval.target_ids:
        if not target.startswith(definition.target_prefixes):
            violations.append(
                _violation(
                    "target_type_mismatch",
                    "target_ids",
                    f"Target {target} is not valid for {approval.action_type}.",
                )
            )
    created = _timestamp(approval.created_at)
    expires = _timestamp(approval.expires_at)
    ttl_seconds = expires - created
    if ttl_seconds <= 0:
        violations.append(
            _violation("invalid_ttl", "expires_at", "The plan must expire after it was created.")
        )
    elif ttl_seconds > definition.max_ttl_seconds:
        violations.append(
            _violation(
                "ttl_exceeds_limit",
                "expires_at",
                f"The plan TTL exceeds {definition.max_ttl_seconds} seconds.",
            )
        )
    if not definition.reversible and not approval.irreversible_risks:
        violations.append(
            _violation(
                "missing_irreversible_risk",
                "irreversible_risks",
                "An irreversible action must describe at least one irreversible risk.",
            )
        )
    if approval.impact_scope and len(approval.impact_scope) > 32:
        violations.append(
            _violation("impact_scope_too_large", "impact_scope", "At most 32 impact items are allowed.")
        )
    return _report(approval, definition, violations)


def catalog_mapping() -> dict[str, Any]:
    return {
        "schema_version": "highwall.response-action-catalog.v1",
        "actions": [definition.to_mapping() for definition in ACTION_CATALOG],
    }


def _report(
    approval: ApprovalRecord,
    definition: ActionDefinition | None,
    violations: list[dict[str, str]],
) -> dict[str, Any]:
    return {
        "approval_id": approval.approval_id,
        "action_type": approval.action_type,
        "valid": not violations,
        "policy_version": "highwall.response-action-catalog.v1",
        "definition": definition.to_mapping() if definition is not None else None,
        "violations": violations,
    }


def _violation(code: str, field: str, message: str) -> dict[str, str]:
    return {"code": code, "field": field, "message": message}


def _timestamp(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


__all__ = [
    "ACTION_CATALOG",
    "ActionDefinition",
    "action_definition",
    "catalog_mapping",
    "validate_approval_policy",
]
