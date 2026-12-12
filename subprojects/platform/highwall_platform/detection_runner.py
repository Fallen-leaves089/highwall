"""Recoverable, bounded execution of the detection engine."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from .campaign import CampaignCorrelator, CampaignError
from .detection import DetectionEngine, DetectionRun
from .detection_store import DetectionStore
from .event import canonical_timestamp, utc_now
from .query import EventFilter, EventQueryService


class DetectionRunnerError(ValueError):
    """Raised when the detection runner configuration or checkpoint is invalid."""


@dataclass(frozen=True)
class DetectionRunnerResult:
    tenant_id: str
    evaluated_events: int
    new_events: int
    run: DetectionRun | None
    campaigns: int
    checkpoint: tuple[str, str] | None
    has_more: bool


class DetectionRunner:
    """Poll an event source with a durable checkpoint and lookback window.

    The lookback is intentionally larger than the largest detection rule
    window. Findings are upserted by stable IDs, so replaying the overlap is
    safe after a crash or late event.
    """

    def __init__(
        self,
        source: EventQueryService,
        store: DetectionStore,
        *,
        tenant_id: str,
        engine: DetectionEngine | None = None,
        batch_size: int = 5000,
        lookback_seconds: int = 86400,
        poll_interval_seconds: float = 30.0,
        campaign_window_days: int = 7,
        campaign_max_gap_hours: int = 72,
    ) -> None:
        if not tenant_id or len(tenant_id) > 128:
            raise DetectionRunnerError("tenant_id is required and must be up to 128 characters")
        if not 1 <= batch_size <= 10000:
            raise DetectionRunnerError("batch_size must be between 1 and 10000")
        if not 60 <= lookback_seconds <= 7 * 86400:
            raise DetectionRunnerError("lookback_seconds must be between 60 and 604800")
        if not 0.5 <= poll_interval_seconds <= 3600:
            raise DetectionRunnerError("poll_interval_seconds must be between 0.5 and 3600")
        self.source = source
        self.store = store
        self.tenant_id = tenant_id
        self.engine = engine or DetectionEngine()
        self.batch_size = batch_size
        self.lookback_seconds = lookback_seconds
        self.poll_interval_seconds = poll_interval_seconds
        try:
            self.campaign_correlator = CampaignCorrelator(
                window_days=campaign_window_days,
                max_gap_hours=campaign_max_gap_hours,
            )
        except CampaignError as exc:
            raise DetectionRunnerError(str(exc)) from exc
        max_window = max(rule.window_seconds for rule in self.engine.rules)
        if lookback_seconds < max_window:
            raise DetectionRunnerError("lookback_seconds must cover the largest rule window")

    def run_once(self) -> DetectionRunnerResult:
        checkpoint = self.store.get_checkpoint(tenant_id=self.tenant_id)
        start_time = _checkpoint_start(checkpoint, self.lookback_seconds) if checkpoint else ""
        events = self.source.query_events(
            EventFilter(
                tenant_id=self.tenant_id,
                start_time=start_time,
                limit=self.batch_size,
            )
        )
        if checkpoint is not None:
            new_events = [
                event
                for event in events
                if (event.observed_at, event.event_id) > checkpoint
            ]
        else:
            new_events = list(events)
        if not events:
            return DetectionRunnerResult(
                tenant_id=self.tenant_id,
                evaluated_events=0,
                new_events=0,
                run=None,
                campaigns=0,
                checkpoint=checkpoint,
                has_more=False,
            )
        run = self.engine.evaluate(
            events,
            tenant_id=self.tenant_id,
            window_start=start_time,
            window_end=max(event.observed_at for event in events),
        )
        self.store.put_run(run)
        campaigns = self.campaign_correlator.correlate(
            self.store.list_findings(tenant_id=self.tenant_id, limit=5000)
        )
        self.store.put_campaigns(campaigns)
        latest = max((event.observed_at, event.event_id) for event in new_events) if new_events else checkpoint
        if new_events and latest is not None:
            self.store.set_checkpoint(
                tenant_id=self.tenant_id,
                observed_at=latest[0],
                event_id=latest[1],
                updated_at=utc_now(),
            )
        return DetectionRunnerResult(
            tenant_id=self.tenant_id,
            evaluated_events=len(events),
            new_events=len(new_events),
            run=run,
            campaigns=len(campaigns),
            checkpoint=latest,
            has_more=len(events) >= self.batch_size,
        )

    def run_forever(
        self,
        *,
        stop_requested: Callable[[], bool] | None = None,
        on_result: Callable[[DetectionRunnerResult], None] | None = None,
    ) -> None:
        """Poll until interrupted or ``stop_requested`` becomes true."""

        while stop_requested is None or not stop_requested():
            result = self.run_once()
            if on_result is not None:
                on_result(result)
            time.sleep(self.poll_interval_seconds)


def _checkpoint_start(checkpoint: tuple[str, str], lookback_seconds: int) -> str:
    observed_at = canonical_timestamp(checkpoint[0], "checkpoint observed_at")
    parsed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    start = parsed - timedelta(seconds=lookback_seconds)
    return start.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


__all__ = ["DetectionRunner", "DetectionRunnerError", "DetectionRunnerResult"]
