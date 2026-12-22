"""Static console delivery with an allowlisted SPA fallback."""

from __future__ import annotations

from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response
from starlette.types import Scope

CLIENT_ROUTE_PREFIXES: tuple[str, ...] = (
    "/cases",
    "/hunt",
    "/detections",
    "/approvals",
    "/system",
)


class SpaStaticFiles(StaticFiles):
    """Serve the application shell only for known client-side routes."""

    async def get_response(self, path: str, scope: Scope) -> Response:
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code != 404 or not _is_client_route(path):
                raise
            return await super().get_response("index.html", scope)


def _is_client_route(path: str) -> bool:
    # The static file lookup normalizes the path with the platform separator.
    route = "/" + path.replace("\\", "/").strip("/")
    if route.startswith("/api"):
        return False
    return any(
        route == prefix or route.startswith(prefix + "/")
        for prefix in CLIENT_ROUTE_PREFIXES
    )
