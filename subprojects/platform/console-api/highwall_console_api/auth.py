"""Authentication, role resolution and tenant scoping.

Demo mode exposes an explicit role switcher for reviewers. Live mode only
trusts an identity header that is injected by an authenticating reverse proxy
or OIDC gateway; roles are never accepted from request bodies or query
strings.

The principal also carries the tenant scope. Every data access is checked
against that scope so a single identity cannot read another tenant's cases,
entities or response plans.
"""

from __future__ import annotations

from dataclasses import dataclass

from .config import Settings
from .errors import Forbidden, Unauthorized

ROLE_VIEWER = "viewer"
ROLE_ANALYST = "analyst"
ROLE_RESPONDER = "responder"
ROLE_ADMIN = "admin"

ROLES: tuple[str, ...] = (ROLE_VIEWER, ROLE_ANALYST, ROLE_RESPONDER, ROLE_ADMIN)

ROLE_RANK: dict[str, int] = {
    ROLE_VIEWER: 0,
    ROLE_ANALYST: 1,
    ROLE_RESPONDER: 2,
    ROLE_ADMIN: 3,
}

DEMO_ROLE_HEADER = "x-workbench-role"
DEMO_SUBJECT_HEADER = "x-workbench-subject"
TRUSTED_ROLE_HEADER = "x-forwarded-role"


@dataclass(frozen=True)
class Principal:
    """The authenticated (or explicitly demo) identity of a request."""

    subject: str
    role: str
    demo: bool
    tenants: tuple[str, ...] = ()

    def has_role(self, minimum: str) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[minimum]

    def has_tenant(self, tenant_id: str) -> bool:
        """Return whether the principal may read the given tenant."""

        if not self.tenants:
            return False
        return tenant_id in self.tenants

    def scope(self, tenant_id: str) -> str:
        """Return the tenant or raise when it is outside the principal scope."""

        if not self.has_tenant(tenant_id):
            raise Forbidden(
                "The requested tenant is outside the scope of the current identity.",
                code="tenant_not_allowed",
                fields={"tenant_id": "not in the scope of the current identity"},
            )
        return tenant_id


def resolve_principal(headers: dict[str, str], settings: Settings) -> Principal:
    """Resolve the request principal according to the active mode."""

    if settings.demo_mode:
        requested = (headers.get(DEMO_ROLE_HEADER) or "").strip().lower()
        if not requested:
            requested = ROLE_VIEWER
        if requested not in ROLE_RANK:
            raise Forbidden(
                "The requested demo role is not recognized.",
                code="invalid_role",
                fields={"role": "must be one of: " + ", ".join(ROLES)},
            )
        subject = (headers.get(DEMO_SUBJECT_HEADER) or "").strip()
        if not subject or len(subject) > 128:
            subject = f"demo-{requested}"
        return Principal(
            subject=subject,
            role=requested,
            demo=True,
            tenants=(settings.demo_tenant,),
        )

    identity_header = settings.trusted_identity_header.lower()
    subject = (headers.get(identity_header) or "").strip()
    if not subject:
        raise Unauthorized("A trusted identity header is required.")
    if len(subject) > 128:
        raise Unauthorized("The identity header value is not acceptable.")
    role = (headers.get(TRUSTED_ROLE_HEADER) or "").strip().lower()
    if not role:
        raise Unauthorized("A trusted role header is required.")
    if role not in ROLE_RANK:
        raise Forbidden("The identity is not mapped to a workbench role.")
    tenants = _resolve_tenants(headers, settings)
    if not tenants:
        raise Unauthorized("A trusted tenant scope is required.")
    return Principal(subject=subject, role=role, demo=False, tenants=tenants)


def require_role(principal: Principal, minimum: str) -> None:
    """Raise :class:`Forbidden` when the principal lacks ``minimum``."""

    if not principal.has_role(minimum):
        raise Forbidden(
            f"This action requires the {minimum} role or higher.",
            fields={"required_role": minimum, "actual_role": principal.role},
        )


def require_tenant_access(principal: Principal, tenant_id: str, *, resource: str) -> None:
    """Raise :class:`Forbidden` when an object is outside the tenant scope."""

    if not principal.has_tenant(tenant_id):
        raise Forbidden(
            f"The requested {resource} is outside the tenant scope of the current identity.",
            code="tenant_not_allowed",
            fields={"tenant_id": "not in the scope of the current identity"},
        )


def _resolve_tenants(headers: dict[str, str], settings: Settings) -> tuple[str, ...]:
    """Read the tenant scope from the trusted tenant header."""

    raw = (headers.get(settings.trusted_tenant_header.lower()) or "").strip()
    if not raw:
        return ()
    tenants = tuple(item.strip() for item in raw.split(",") if item.strip())
    for tenant in tenants:
        if len(tenant) > 128:
            raise Unauthorized("The tenant scope header value is not acceptable.")
    return tenants
