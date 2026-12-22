"""Schema statements for PostgreSQL-backed Workbench control data."""

from __future__ import annotations

CONTROL_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS workbench_cases (
        tenant_id TEXT NOT NULL,
        case_id TEXT NOT NULL,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        advisory TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        owner TEXT NOT NULL,
        affected_entity_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
        evidence_count INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (tenant_id, case_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS workbench_cases_queue_idx
    ON workbench_cases(tenant_id, updated_at DESC, case_id DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS workbench_approvals (
        tenant_id TEXT NOT NULL,
        approval_id TEXT NOT NULL,
        action_type TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        target_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
        target_values JSONB NOT NULL DEFAULT '[]'::jsonb,
        reason TEXT NOT NULL DEFAULT '',
        requested_by TEXT NOT NULL,
        plan_sha256 TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        expires_at TIMESTAMPTZ NOT NULL,
        decided_at TIMESTAMPTZ,
        decided_by TEXT,
        decision_comment TEXT,
        execution_status TEXT NOT NULL,
        impact_scope JSONB NOT NULL DEFAULT '[]'::jsonb,
        irreversible_risks JSONB NOT NULL DEFAULT '[]'::jsonb,
        PRIMARY KEY (tenant_id, approval_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS workbench_approvals_queue_idx
    ON workbench_approvals(tenant_id, status, created_at DESC, approval_id DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS workbench_saved_queries (
        tenant_id TEXT NOT NULL,
        query_id TEXT NOT NULL,
        name TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        parameters JSONB NOT NULL DEFAULT '{}'::jsonb,
        PRIMARY KEY (tenant_id, query_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS workbench_response_executions (
        tenant_id TEXT NOT NULL,
        execution_id TEXT NOT NULL,
        approval_id TEXT NOT NULL,
        action_type TEXT NOT NULL,
        plan_sha256 TEXT NOT NULL,
        status TEXT NOT NULL,
        attempt INTEGER NOT NULL,
        requested_by TEXT NOT NULL,
        started_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        completed_at TIMESTAMPTZ,
        result_summary TEXT NOT NULL DEFAULT '',
        error_code TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (tenant_id, execution_id),
        UNIQUE (tenant_id, approval_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS workbench_response_executions_queue_idx
    ON workbench_response_executions(tenant_id, status, updated_at DESC)
    """,
)
