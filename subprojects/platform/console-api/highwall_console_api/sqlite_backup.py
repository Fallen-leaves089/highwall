"""Online SQLite backup and verified restore for platform state stores."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path


class SQLiteBackupError(RuntimeError):
    """Raised when a SQLite backup cannot be created safely."""


class SQLiteRestoreError(RuntimeError):
    """Raised when a SQLite backup cannot be restored safely."""


@dataclass(frozen=True)
class SQLiteBackupResult:
    path: Path
    sha256: str
    page_count: int


def backup_sqlite(source: Path, target: Path) -> SQLiteBackupResult:
    """Create one consistent online snapshot of a live SQLite database."""

    source_path = source.expanduser().resolve()
    target_path = target.expanduser().resolve()
    sidecar = _checksum_path(target_path)
    if not source_path.is_file():
        raise SQLiteBackupError("SQLite source database does not exist")
    if target_path.exists() or sidecar.exists():
        raise SQLiteBackupError("SQLite backup target or checksum file already exists")
    if not target_path.parent.is_dir():
        raise SQLiteBackupError("SQLite backup target directory does not exist")
    temporary = _temporary_path(target_path)
    try:
        source_connection = _connect_read_only(source_path)
        target_connection = sqlite3.connect(temporary)
        try:
            source_connection.backup(target_connection)
            integrity = target_connection.execute("PRAGMA integrity_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise SQLiteBackupError("SQLite backup integrity check failed")
            page_count = int(target_connection.execute("PRAGMA page_count").fetchone()[0])
        finally:
            target_connection.close()
            source_connection.close()
        os.replace(temporary, target_path)
        os.chmod(target_path, 0o600)
        raw = target_path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        with sidecar.open("x", encoding="ascii", newline="\n") as handle:
            handle.write(f"{digest}  {target_path.name}\n")
        os.chmod(sidecar, 0o600)
    except SQLiteBackupError:
        _remove_if_exists(temporary)
        raise
    except (OSError, sqlite3.Error) as exc:
        _remove_if_exists(temporary)
        for candidate in (target_path, sidecar):
            _remove_if_exists(candidate)
        raise SQLiteBackupError("SQLite backup failed") from exc
    return SQLiteBackupResult(path=target_path, sha256=digest, page_count=page_count)


def restore_sqlite(
    source: Path,
    target: Path,
    *,
    confirm: bool = False,
    replace_existing: bool = False,
) -> SQLiteBackupResult:
    """Verify and atomically restore one SQLite snapshot."""

    if not confirm:
        raise SQLiteRestoreError("SQLite restore requires explicit confirmation")
    source_path = source.expanduser().resolve()
    target_path = target.expanduser().resolve()
    digest = _verify_backup(source_path)
    if not target_path.parent.is_dir():
        raise SQLiteRestoreError("SQLite restore target directory does not exist")
    if target_path.exists() and not replace_existing:
        raise SQLiteRestoreError(
            "SQLite restore target exists; set replace_existing to overwrite it"
        )
    for suffix in ("-wal", "-shm"):
        if Path(str(target_path) + suffix).exists():
            raise SQLiteRestoreError(
                "SQLite target has active or stale WAL files; stop writers and checkpoint first"
            )
    temporary = _temporary_path(target_path)
    try:
        backup_connection = _connect_read_only(source_path)
        restored_connection = sqlite3.connect(temporary)
        try:
            backup_connection.backup(restored_connection)
            integrity = restored_connection.execute("PRAGMA integrity_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise SQLiteRestoreError("restored SQLite integrity check failed")
            page_count = int(restored_connection.execute("PRAGMA page_count").fetchone()[0])
        finally:
            restored_connection.close()
            backup_connection.close()
        os.replace(temporary, target_path)
        os.chmod(target_path, 0o600)
    except SQLiteRestoreError:
        _remove_if_exists(temporary)
        raise
    except (OSError, sqlite3.Error) as exc:
        _remove_if_exists(temporary)
        raise SQLiteRestoreError("SQLite restore failed") from exc
    return SQLiteBackupResult(path=target_path, sha256=digest, page_count=page_count)


def verify_sqlite_backup(source: Path) -> SQLiteBackupResult:
    """Verify checksum and SQLite integrity without changing a target."""

    source_path = source.expanduser().resolve()
    digest = _verify_backup(source_path)
    try:
        connection = _connect_read_only(source_path)
        try:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise SQLiteRestoreError("SQLite backup integrity check failed")
            page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
        finally:
            connection.close()
    except SQLiteRestoreError:
        raise
    except sqlite3.Error as exc:
        raise SQLiteRestoreError("SQLite backup is not a valid database") from exc
    return SQLiteBackupResult(path=source_path, sha256=digest, page_count=page_count)


def _verify_backup(path: Path) -> str:
    sidecar = _checksum_path(path)
    if not path.is_file() or not sidecar.is_file():
        raise SQLiteRestoreError("SQLite backup file or checksum file is missing")
    try:
        expected = sidecar.read_text(encoding="ascii").strip().split(maxsplit=1)[0]
    except (OSError, UnicodeDecodeError, IndexError) as exc:
        raise SQLiteRestoreError("SQLite backup checksum file is invalid") from exc
    if len(expected) != 64 or any(character not in "0123456789abcdef" for character in expected):
        raise SQLiteRestoreError("SQLite backup checksum file is invalid")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise SQLiteRestoreError("SQLite backup checksum mismatch")
    return actual


def _connect_read_only(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)


def _checksum_path(path: Path) -> Path:
    return path.with_name(path.name + ".sha256")


def _temporary_path(path: Path) -> Path:
    return path.with_name(f".{path.name}.{os.getpid()}.tmp")


def _remove_if_exists(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
