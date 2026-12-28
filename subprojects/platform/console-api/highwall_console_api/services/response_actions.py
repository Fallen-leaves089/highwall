"""Typed response action contracts and the side-effect-free demo adapter."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..models import ApprovalRecord, ExecutionStatus, ResponseExecutionRecord

RESPONSE_ACTION_TYPES = frozenset(
    {
        "quarantine_endpoint",
        "rotate_service_credential",
        "revoke_active_session",
    }
)


@dataclass(frozen=True)
class ResponseActionResult:
    """The bounded result returned by a typed response adapter."""

    status: ExecutionStatus
    summary: str = ""
    error_code: str = ""


class ResponseExecutor(Protocol):
    """Execute only allowlisted response action types."""

    @property
    def supported_actions(self) -> frozenset[str]:
        ...

    def execute(
        self,
        approval: ApprovalRecord,
        execution: ResponseExecutionRecord,
    ) -> ResponseActionResult:
        ...


class SimulatedResponseExecutor:
    """A side-effect-free demo executor with the production protocol."""

    @property
    def supported_actions(self) -> frozenset[str]:
        return RESPONSE_ACTION_TYPES

    def execute(
        self,
        approval: ApprovalRecord,
        execution: ResponseExecutionRecord,
    ) -> ResponseActionResult:
        return ResponseActionResult(
            status=ExecutionStatus.succeeded,
            summary=(
                f"simulated {approval.action_type} for {len(approval.target_ids)} target(s) "
                f"using execution {execution.execution_id}"
            ),
        )
