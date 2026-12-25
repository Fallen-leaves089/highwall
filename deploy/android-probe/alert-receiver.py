#!/data/data/com.termux/files/usr/bin/python
"""Authenticated Alertmanager webhook receiver for Termux notifications."""

from __future__ import annotations

import argparse
import fcntl
import hmac
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MAX_BODY_BYTES = 1024 * 1024


def parse_args() -> argparse.Namespace:
    home = Path(os.environ.get("HOME", "/data/data/com.termux/files/home"))
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=19094)
    parser.add_argument("--token-file", default=str(home / ".highwall/alert-receiver.token"))
    parser.add_argument("--lock-file", default=str(home / ".highwall/alert-receiver.lock"))
    parser.add_argument("--pid-file", default=str(home / ".highwall/alert-receiver.pid"))
    parser.add_argument("--status-file", default=str(home / ".highwall/alert-receiver-status.json"))
    parser.add_argument("--log-file", default=str(home / ".highwall/alert-receiver.log"))
    return parser.parse_args()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def rotate_log(path: Path) -> None:
    if path.is_file() and path.stat().st_size > 262144:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-200:]
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
        temporary.replace(path)


def atomic_json(path: Path, payload: dict[str, object]) -> None:
    temporary = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    temporary.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    temporary.chmod(0o600)
    temporary.replace(path)


def summarize(alerts: list[dict[str, Any]]) -> tuple[str, list[str]]:
    parts: list[str] = []
    for alert in alerts[:8]:
        labels = alert.get("labels") if isinstance(alert.get("labels"), dict) else {}
        name = str(labels.get("alertname", "unknown"))
        severity = str(labels.get("severity", "unknown"))
        status = str(alert.get("status", "unknown"))
        parts.append(f"{name} [{severity}] {status}")
    if len(alerts) > 8:
        parts.append(f"... +{len(alerts) - 8} more")
    return "; ".join(parts), parts


def build_handler(
    token: str,
    status_file: Path,
    log_file: Path,
) -> type[BaseHTTPRequestHandler]:
    expected_authorization = f"Bearer {token}".encode("ascii")

    class AlertHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "HighWallPhoneAlerts/1.0"
        sys_version = ""

        def log_message(self, _format: str, *_args: object) -> None:
            return

        def log_event(self, message: str) -> None:
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(f"{utc_now()} remote={self.client_address[0]} {message}\n")

        def send_json(self, status: int, payload: dict[str, object]) -> None:
            body = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if self.path != "/alerts":
                self.send_json(404, {"error": "not_found"})
                return
            authorization = self.headers.get("Authorization", "").encode("ascii", errors="ignore")
            if not hmac.compare_digest(authorization, expected_authorization):
                self.log_event("result=unauthorized")
                self.send_json(401, {"error": "unauthorized"})
                return
            length_raw = self.headers.get("Content-Length", "")
            try:
                length = int(length_raw)
            except ValueError:
                self.send_json(411, {"error": "content_length_required"})
                return
            if length < 1 or length > MAX_BODY_BYTES:
                self.send_json(413, {"error": "invalid_body_size"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.send_json(400, {"error": "invalid_json"})
                return
            alerts = payload.get("alerts") if isinstance(payload, dict) else None
            if not isinstance(alerts, list) or not all(isinstance(item, dict) for item in alerts):
                self.send_json(400, {"error": "invalid_alert_payload"})
                return

            firing = any(str(item.get("status", "")).lower() == "firing" for item in alerts)
            summary, names = summarize(alerts)
            state = "firing" if firing else "resolved"
            title = f"HighWall alerts: {state} ({len(alerts)})"
            content = summary or "Alertmanager sent an empty alert batch"
            notification = shutil.which("termux-notification")
            delivered = False
            if notification:
                try:
                    result = subprocess.run(
                        [
                            notification,
                            "--id",
                            "highwall-alerts",
                            "--title",
                            title,
                            "--content",
                            content,
                            "--priority",
                            "max" if firing else "default",
                            "--sound",
                            "--vibrate",
                            "800,300,800" if firing else "300",
                        ],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=10,
                        check=False,
                    )
                    delivered = result.returncode == 0
                except (OSError, subprocess.TimeoutExpired):
                    delivered = False
            status_payload = {
                "received_at": utc_now(),
                "status": state,
                "count": len(alerts),
                "alerts": names,
                "notification_delivered": delivered,
            }
            atomic_json(status_file, status_payload)
            self.log_event(f"result={'delivered' if delivered else 'notification_failed'} state={state} count={len(alerts)}")
            if not delivered:
                self.send_json(503, {"error": "notification_failed"})
                return
            self.send_json(200, {"status": "accepted"})

    return AlertHandler


def main() -> int:
    options = parse_args()
    token_path = Path(options.token_file)
    lock_path = Path(options.lock_file)
    pid_path = Path(options.pid_file)
    status_path = Path(options.status_file)
    log_path = Path(options.log_file)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    if not token_path.is_file():
        print(f"alert receiver token file is missing: {token_path}", file=sys.stderr)
        return 1
    try:
        token = token_path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        print("alert receiver token file is unreadable", file=sys.stderr)
        return 1
    if len(token) < 32:
        print("alert receiver token must contain at least 32 characters", file=sys.stderr)
        return 1

    lock_handle = lock_path.open("a+", encoding="ascii")
    try:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0
    pid_path.write_text(f"{os.getpid()}\n", encoding="ascii")
    rotate_log(log_path)

    handler = build_handler(token, status_path, log_path)
    server = ThreadingHTTPServer((options.host, options.port), handler)
    server.daemon_threads = True
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(f"{utc_now()} receiver_started host={options.host} port={options.port}\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        lock_handle.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
