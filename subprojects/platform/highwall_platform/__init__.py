"""HighWall APT platform foundation."""

from .detection import BUILTIN_RULES, CaseDraft, DetectionEngine, DetectionFinding, DetectionRule, DetectionRun
from .detection_runner import DetectionRunner, DetectionRunnerError, DetectionRunnerResult
from .event import EventEnvelope, EventValidationError, build_event
from .source_adapters import (
    SourceAdapterError,
    normalize_agent_event,
    normalize_cloud_event,
    normalize_edr_event,
    normalize_idp_event,
    normalize_network_event,
)

__all__ = [
    "BUILTIN_RULES",
    "CaseDraft",
    "DetectionEngine",
    "DetectionFinding",
    "DetectionRule",
    "DetectionRun",
    "DetectionRunner",
    "DetectionRunnerError",
    "DetectionRunnerResult",
    "EventEnvelope",
    "EventValidationError",
    "SourceAdapterError",
    "build_event",
    "normalize_agent_event",
    "normalize_cloud_event",
    "normalize_edr_event",
    "normalize_idp_event",
    "normalize_network_event",
]
__version__ = "0.1.0.dev0"
