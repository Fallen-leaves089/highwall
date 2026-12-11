"""Shared test helpers."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

CONSOLE_API_ROOT = Path(__file__).resolve().parent.parent
if str(CONSOLE_API_ROOT) not in sys.path:
    sys.path.insert(0, str(CONSOLE_API_ROOT))

from highwall_console_api.app import create_app  # noqa: E402
from highwall_console_api.config import Settings  # noqa: E402

FIXTURE_DIR = CONSOLE_API_ROOT.parent / "fixtures" / "workbench"


def build_settings(**overrides: Any) -> Settings:
    """Build deterministic settings for the demo fixture data set."""

    values: dict[str, Any] = {
        "mode": "demo",
        "host": "127.0.0.1",
        "port": 18093,
        "fixture_dir": FIXTURE_DIR,
        "replay_enabled": False,
        "console_dist": None,
        "trusted_identity_header": "",
        "trusted_tenant_header": "x-forwarded-tenant",
        "allowed_origins": (),
    }
    values.update(overrides)
    return Settings(**values)


def build_client(**overrides: Any) -> TestClient:
    """Build a test client bound to the demo fixture data set."""

    return TestClient(create_app(build_settings(**overrides)), raise_server_exceptions=False)


def role_headers(role: str) -> dict[str, str]:
    """Return the demo role header for a request."""

    return {"x-workbench-role": role}
