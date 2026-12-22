"""Compatibility facade for the PostgreSQL Workbench control store."""

from __future__ import annotations

from .postgres_approvals import ApprovalPostgresMixin
from .postgres_base import ControlStoreError as ControlStoreError
from .postgres_cases import CasePostgresMixin
from .postgres_queries import SavedQueryPostgresMixin
from .postgres_rows import _approval_from_row as _approval_from_row
from .postgres_rows import _case_from_row as _case_from_row
from .postgres_rows import _query_from_row as _query_from_row
from .postgres_rows import _response_execution_from_row as _response_execution_from_row
from .postgres_sql import _json_value as _json_value
from .postgres_sql import _load_psycopg as _load_psycopg
from .postgres_sql import _now as _now
from .postgres_sql import _tenant_filter as _tenant_filter
from .postgres_sql import _timestamp as _timestamp
from .postgres_sql import _timestamp_is_stale as _timestamp_is_stale
from .postgres_sql import _token as _token


class PostgresWorkbenchControlStore(
    CasePostgresMixin,
    ApprovalPostgresMixin,
    SavedQueryPostgresMixin,
):
    """Durable Workbench cases, approvals and saved queries."""


__all__ = ["ControlStoreError", "PostgresWorkbenchControlStore"]
