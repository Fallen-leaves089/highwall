"""Optional Kafka/Redpanda event bus adapter."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .bus import EventBusError, PublishResult
from .event import EventEnvelope

_TOPIC_RE = re.compile(r"^[A-Za-z0-9._-]{1,249}$")
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_RESERVED_CONFIG = frozenset(
    {
        "bootstrap.servers",
        "client.id",
        "enable.idempotence",
        "acks",
        "message.timeout.ms",
        "socket.timeout.ms",
    }
)


class KafkaBusError(EventBusError):
    """Raised when Kafka/Redpanda delivery cannot be confirmed."""


@dataclass(frozen=True)
class KafkaBusConfig:
    bootstrap_servers: str
    topic: str
    client_id: str = "highwall-platform"
    timeout_seconds: float = 10.0
    extra_config: Mapping[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        servers = [server.strip() for server in self.bootstrap_servers.split(",")]
        if not servers or any(not server for server in servers):
            raise ValueError("bootstrap_servers must contain one or more host:port values")
        if any(any(char.isspace() for char in server) for server in servers):
            raise ValueError("bootstrap_servers contains whitespace")
        if not _TOPIC_RE.fullmatch(self.topic):
            raise ValueError("topic contains unsupported characters")
        if not _CLIENT_ID_RE.fullmatch(self.client_id):
            raise ValueError("client_id contains unsupported characters")
        if not 0.1 <= self.timeout_seconds <= 120:
            raise ValueError("Kafka timeout must be between 0.1 and 120 seconds")
        for key, value in self.extra_config.items():
            if not isinstance(key, str) or not key or any(ord(char) < 0x20 for char in key):
                raise ValueError("Kafka extra_config contains an invalid key")
            if not isinstance(value, str) or any(ord(char) < 0x20 for char in value):
                raise ValueError("Kafka extra_config contains an invalid value")
            if key in _RESERVED_CONFIG:
                raise ValueError(f"Kafka extra_config must not override {key}")


class KafkaEventBus:
    def __init__(self, config: KafkaBusConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        try:
            confluent_kafka = _load_confluent_kafka()
            producer_config: dict[str, Any] = {
                "bootstrap.servers": config.bootstrap_servers,
                "client.id": config.client_id,
                "enable.idempotence": True,
                "acks": "all",
                "message.timeout.ms": int(config.timeout_seconds * 1000),
                "socket.timeout.ms": int(config.timeout_seconds * 1000),
            }
            producer_config.update(config.extra_config)
            self._producer = confluent_kafka.Producer(producer_config)
        except KafkaBusError:
            raise
        except Exception as exc:
            raise KafkaBusError("cannot initialize Kafka producer") from exc

    def publish(self, events: Sequence[EventEnvelope]) -> PublishResult:
        if not events:
            return PublishResult(published=0)
        delivered = 0
        failures: list[str] = []
        callback_lock = threading.Lock()

        def on_delivery(error: Any, message: Any) -> None:
            nonlocal delivered
            with callback_lock:
                if error is not None:
                    failures.append(str(error)[:256])
                else:
                    delivered += 1

        with self._lock:
            for event in events:
                payload = event.to_json().encode("utf-8")
                headers = [
                    ("schema_version", event.schema_version.encode("utf-8")),
                    ("event_id", event.event_id.encode("utf-8")),
                    ("source_id", event.source_id.encode("utf-8")),
                    ("integrity_digest", event.integrity_digest.encode("utf-8")),
                ]
                self._produce_with_retry(
                    key=event.tenant_id.encode("utf-8"),
                    value=payload,
                    headers=headers,
                    on_delivery=on_delivery,
                )
            deadline = time.monotonic() + self.config.timeout_seconds
            while delivered + len(failures) < len(events) and time.monotonic() < deadline:
                self._producer.poll(0.1)
            remaining = self._producer.flush(max(0.0, deadline - time.monotonic()))
        if failures or remaining or delivered != len(events):
            raise KafkaBusError(
                f"Kafka delivery incomplete: delivered={delivered} "
                f"failed={len(failures)} flush_remaining={remaining}"
            )
        return PublishResult(published=delivered)

    def health(self) -> dict[str, object]:
        try:
            metadata = self._producer.list_topics(timeout=self.config.timeout_seconds)
        except Exception as exc:
            raise KafkaBusError("Kafka metadata request failed") from exc
        topic = metadata.topics.get(self.config.topic)
        if topic is None:
            raise KafkaBusError(f"Kafka topic does not exist: {self.config.topic}")
        topic_error = getattr(topic, "error", None)
        if topic_error:
            raise KafkaBusError(f"Kafka topic is unavailable: {topic_error}")
        return {
            "status": "ok",
            "backend": "kafka",
            "topic": self.config.topic,
            "partitions": len(getattr(topic, "partitions", {})),
        }

    def close(self) -> None:
        try:
            self._producer.flush(self.config.timeout_seconds)
        except Exception:
            return

    def _produce_with_retry(
        self,
        *,
        key: bytes,
        value: bytes,
        headers: list[tuple[str, bytes]],
        on_delivery: Any,
    ) -> None:
        deadline = time.monotonic() + self.config.timeout_seconds
        while True:
            try:
                self._producer.produce(
                    self.config.topic,
                    key=key,
                    value=value,
                    headers=headers,
                    on_delivery=on_delivery,
                )
                return
            except BufferError as exc:
                if time.monotonic() >= deadline:
                    raise KafkaBusError("Kafka producer queue remained full") from exc
                self._producer.poll(0.1)
            except Exception as exc:
                raise KafkaBusError("Kafka produce failed") from exc


def _load_confluent_kafka() -> Any:
    try:
        import confluent_kafka  # type: ignore[import-not-found]
    except ImportError as exc:
        raise KafkaBusError(
            "confluent-kafka is required for the Kafka/Redpanda adapter; install highwall-platform[bus]"
        ) from exc
    return confluent_kafka
