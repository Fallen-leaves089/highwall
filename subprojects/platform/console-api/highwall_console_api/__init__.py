"""HighWall APT Workbench console API.

The console API is a read-heavy investigation surface for cases, entities,
structured event hunting, typed response approvals and platform health.

Security boundaries enforced by this package:

- Demo mode never requires PostgreSQL, ClickHouse, Kafka or Docker and only
  binds to loopback addresses.
- No endpoint accepts raw SQL, shell commands, scripts or plugin code.
- Credentials, cookies, authorization headers, request/response bodies, DSNs
  and private keys are redacted before any payload leaves the process.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0.dev0"
