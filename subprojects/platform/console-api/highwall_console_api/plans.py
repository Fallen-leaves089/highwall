"""Deterministic plan hashing for typed response plans.

The plan hash is the integrity anchor between the approval request and the
decision. It is always recomputed on the server; a client supplied hash is
only ever compared, never trusted.
"""

from __future__ import annotations

import hashlib
import json

from .models import ApprovalRecord

PLAN_HASH_FIELDS: tuple[str, ...] = (
    "tenant_id",
    "action_type",
    "risk_level",
    "target_ids",
    "target_values",
    "reason",
    "requested_by",
    "created_at",
    "expires_at",
    "impact_scope",
    "irreversible_risks",
)


def compute_plan_hash(approval: ApprovalRecord) -> str:
    """Return the canonical ``sha256:`` digest of the response plan."""

    payload = approval.model_dump(mode="json")
    material = {name: payload[name] for name in PLAN_HASH_FIELDS}
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def compute_execution_id(*, tenant_id: str, approval_id: str, plan_sha256: str) -> str:
    """Return the stable idempotency key for one approved response plan."""

    material = f"{tenant_id}\x00{approval_id}\x00{plan_sha256}".encode("utf-8")
    return "act_" + hashlib.sha256(material).hexdigest()[:24]


def compute_replay_plan_hash(
    *,
    tenant_id: str,
    start_time: str,
    end_time: str,
    sources: list[str],
    targets: list[str],
    limit: int,
) -> str:
    """Return the canonical ``sha256:`` digest of a replay plan.

    The digest covers the whole bounded plan so that a real replay can only
    be confirmed against the exact dry-run that an operator reviewed.
    """

    material = {
        "tenant_id": tenant_id,
        "start_time": start_time,
        "end_time": end_time,
        "sources": sorted(sources),
        "targets": sorted(targets),
        "limit": limit,
    }
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()
