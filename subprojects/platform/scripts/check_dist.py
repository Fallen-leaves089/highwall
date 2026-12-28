"""Reject platform distributions that contain runtime or development material."""

from __future__ import annotations

import sys
import tarfile
import zipfile
from pathlib import Path

FORBIDDEN_SUFFIXES = (".key", ".pem", ".sqlite3", ".sqlite", ".jsonl", ".log")
FORBIDDEN_PARTS = {"__pycache__", "tests", ".coverage", ".mypy_cache", ".ruff_cache"}


def main() -> int:
    dist = Path(sys.argv[1] if len(sys.argv) > 1 else "dist")
    wheels = sorted(dist.glob("*.whl"))
    sdists = sorted(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise SystemExit(f"expected one wheel and one sdist in {dist}")

    with zipfile.ZipFile(wheels[0]) as archive:
        names = archive.namelist()
        _require_paths(
            names,
            member="wheel",
            paths=(
                "highwall_platform/py.typed",
                "highwall_platform/bus.py",
                "highwall_platform/clickhouse.py",
                "highwall_platform/entities.py",
                "highwall_platform/kafka_bus.py",
                "highwall_platform/postgres_entities.py",
                "highwall_platform/query.py",
                "highwall_platform/shipper.py",
                "highwall_platform/state.py",
                "highwall_platform/storage.py",
                "highwall_platform/schemas/highwall.apt.event.v1.schema.json",
            ),
        )
        _reject_forbidden(names, member="wheel")
        metadata_name = next((name for name in names if name.endswith(".dist-info/METADATA")), "")
        if not metadata_name:
            raise SystemExit("wheel is missing METADATA")
        metadata = archive.read(metadata_name).decode("utf-8")
        if "Provides-Extra: bus" not in metadata:
            raise SystemExit("wheel is missing the bus optional dependency")
        if 'Requires-Dist: confluent-kafka' not in metadata:
            raise SystemExit("wheel bus extra does not require confluent-kafka")
        if "Provides-Extra: postgres" not in metadata:
            raise SystemExit("wheel is missing the postgres optional dependency")
        if "Requires-Dist: psycopg" not in metadata:
            raise SystemExit("wheel postgres extra does not require psycopg")

    with tarfile.open(sdists[0]) as archive:
        names = archive.getnames()
        for required in ("LICENSE", "NOTICE"):
            if not any(name.endswith("/" + required) for name in names):
                raise SystemExit(f"sdist is missing {required}")
        _reject_forbidden(names, member="sdist")

    print("distribution contents OK")
    return 0


def _reject_forbidden(names: list[str], *, member: str) -> None:
    bad: list[str] = []
    for name in names:
        path = Path(name)
        if path.suffix in FORBIDDEN_SUFFIXES or FORBIDDEN_PARTS.intersection(path.parts):
            bad.append(name)
    if bad:
        raise SystemExit(f"{member} contains forbidden files: {bad}")


def _require_paths(names: list[str], *, member: str, paths: tuple[str, ...]) -> None:
    for required in paths:
        if not any(name.endswith(required) for name in names):
            raise SystemExit(f"{member} is missing {required}")


if __name__ == "__main__":
    raise SystemExit(main())
