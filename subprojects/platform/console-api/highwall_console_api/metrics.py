"""Small dependency-free Prometheus metrics for the console API."""

from __future__ import annotations

import threading
import time
from collections import defaultdict

_BUCKETS = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


class ConsoleMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started = time.monotonic()
        self._requests_total = 0
        self._request_errors = 0
        self._in_flight = 0
        self._duration_sum = 0.0
        self._bucket_counts = [0] * len(_BUCKETS)
        self._query_rejections: dict[str, int] = defaultdict(int)

    def request_started(self) -> None:
        with self._lock:
            self._in_flight += 1

    def request_finished(self, status_code: int, duration_seconds: float) -> None:
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            self._requests_total += 1
            if status_code >= 400:
                self._request_errors += 1
            self._duration_sum += max(0.0, duration_seconds)
            for index, bound in enumerate(_BUCKETS):
                if duration_seconds <= bound:
                    self._bucket_counts[index] += 1

    def query_rejected(self, reason: str) -> None:
        with self._lock:
            self._query_rejections[reason] += 1

    def render(self) -> str:
        with self._lock:
            requests_total = self._requests_total
            request_errors = self._request_errors
            in_flight = self._in_flight
            duration_sum = self._duration_sum
            bucket_counts = list(self._bucket_counts)
            rejections = dict(self._query_rejections)
            uptime = max(0.0, time.monotonic() - self._started)

        lines = [
            "# HELP highwall_console_http_requests_total Completed HTTP requests.",
            "# TYPE highwall_console_http_requests_total counter",
            f"highwall_console_http_requests_total {requests_total}",
            "# HELP highwall_console_http_request_errors_total HTTP responses with status 400 or higher.",
            "# TYPE highwall_console_http_request_errors_total counter",
            f"highwall_console_http_request_errors_total {request_errors}",
            "# HELP highwall_console_http_in_flight Current in-flight HTTP requests.",
            "# TYPE highwall_console_http_in_flight gauge",
            f"highwall_console_http_in_flight {in_flight}",
            "# HELP highwall_console_http_request_duration_seconds HTTP request duration.",
            "# TYPE highwall_console_http_request_duration_seconds histogram",
        ]
        for bound, count in zip(_BUCKETS, bucket_counts, strict=True):
            label = f"{bound:g}"
            lines.append(
                f'highwall_console_http_request_duration_seconds_bucket{{le="{label}"}} {count}'
            )
        lines.extend(
            [
                (
                    'highwall_console_http_request_duration_seconds_bucket{le="+Inf"} '
                    f"{requests_total}"
                ),
                (
                    "highwall_console_http_request_duration_seconds_sum "
                    f"{duration_sum:.6f}"
                ),
                (
                    "highwall_console_http_request_duration_seconds_count "
                    f"{requests_total}"
                ),
                "# HELP highwall_console_query_rejections_total Queries rejected before completion.",
                "# TYPE highwall_console_query_rejections_total counter",
            ]
        )
        for reason in ("capacity", "timeout"):
            lines.append(
                f'highwall_console_query_rejections_total{{reason="{reason}"}} '
                f"{rejections.get(reason, 0)}"
            )
        lines.extend(
            [
                "# HELP highwall_console_process_uptime_seconds Process uptime.",
                "# TYPE highwall_console_process_uptime_seconds gauge",
                f"highwall_console_process_uptime_seconds {uptime:.3f}",
            ]
        )
        return "\n".join(lines) + "\n"


METRICS = ConsoleMetrics()


def record_query_rejection(reason: str) -> None:
    METRICS.query_rejected(reason)
