"""Prometheus text exposition endpoint."""

from __future__ import annotations

from fastapi import APIRouter
from starlette.responses import Response

from ..metrics import METRICS
from ..services import query_capacity

router = APIRouter(tags=["metrics"], include_in_schema=False)


@router.get("/metrics")
def read_metrics() -> Response:
    capacity = query_capacity()
    lines = [
        METRICS.render().rstrip(),
        "# HELP highwall_console_query_capacity_limit Configured query admission limit.",
        "# TYPE highwall_console_query_capacity_limit gauge",
        f"highwall_console_query_capacity_limit {capacity['limit']}",
        "# HELP highwall_console_query_capacity_available Available query admission slots.",
        "# TYPE highwall_console_query_capacity_available gauge",
        f"highwall_console_query_capacity_available {capacity['available']}",
    ]
    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
