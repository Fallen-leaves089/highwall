from __future__ import annotations

import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from highwall_platform.event import build_event
from highwall_platform.kafka_bus import KafkaBusConfig, KafkaBusError, KafkaEventBus


def _event(event_id: str = "evt_12345678"):
    return build_event(
        event_id=event_id,
        tenant_id="tenant_demo",
        source_id="edge-main",
        source_type="highwall.edge",
        event_class="http_activity",
        observed_at="2026-12-09T04:45:00Z",
        entities={"asset": "asset_public_web"},
    )


class _FakeProducer:
    instances: list["_FakeProducer"] = []
    delivery_error = None
    buffer_failures = 0

    def __init__(self, config) -> None:
        self.config = config
        self.produced = []
        self.polls = 0
        self.flushed = []
        self.topic_error = None
        self.topic_missing = False
        self.__class__.instances.append(self)

    def produce(self, topic, *, key, value, headers, on_delivery):
        if self.__class__.buffer_failures > 0:
            self.__class__.buffer_failures -= 1
            raise BufferError("queue full")
        self.produced.append(
            {"topic": topic, "key": key, "value": value, "headers": headers}
        )
        on_delivery(self.__class__.delivery_error, SimpleNamespace(topic=topic))

    def poll(self, timeout):
        self.polls += 1

    def flush(self, timeout):
        self.flushed.append(timeout)
        return 0

    def list_topics(self, timeout):
        if self.topic_missing:
            return SimpleNamespace(topics={})
        return SimpleNamespace(
            topics={
                "highwall.events.v1": SimpleNamespace(
                    error=self.topic_error,
                    partitions={0: object()},
                )
            }
        )


class KafkaEventBusTests(unittest.TestCase):
    def setUp(self) -> None:
        _FakeProducer.instances = []
        _FakeProducer.delivery_error = None
        _FakeProducer.buffer_failures = 0
        self.module = SimpleNamespace(Producer=_FakeProducer)

    def _bus(self, **overrides):
        config = KafkaBusConfig(
            bootstrap_servers="127.0.0.1:9092",
            topic="highwall.events.v1",
            **overrides,
        )
        with patch("highwall_platform.kafka_bus._load_confluent_kafka", return_value=self.module):
            return KafkaEventBus(config)

    def test_publish_and_health(self) -> None:
        bus = self._bus()
        result = bus.publish([_event("evt_aaaaaaaa"), _event("evt_bbbbbbbb")])
        self.assertEqual(result.published, 2)
        self.assertEqual(len(_FakeProducer.instances[0].produced), 2)
        self.assertEqual(_FakeProducer.instances[0].config["enable.idempotence"], True)
        health = bus.health()
        self.assertEqual(health["partitions"], 1)
        self.assertEqual(health["topic"], "highwall.events.v1")
        bus.close()

    def test_delivery_failure_is_reported(self) -> None:
        _FakeProducer.delivery_error = "broker rejected message"
        bus = self._bus()
        with self.assertRaisesRegex(KafkaBusError, "delivery incomplete"):
            bus.publish([_event()])

    def test_buffer_error_is_retried(self) -> None:
        _FakeProducer.buffer_failures = 1
        bus = self._bus()
        self.assertEqual(bus.publish([_event()]).published, 1)
        self.assertGreaterEqual(_FakeProducer.instances[0].polls, 1)

    def test_health_rejects_missing_or_failed_topic(self) -> None:
        bus = self._bus()
        producer = _FakeProducer.instances[0]
        producer.topic_missing = True
        with self.assertRaisesRegex(KafkaBusError, "does not exist"):
            bus.health()
        producer.topic_missing = False
        producer.topic_error = "leader unavailable"
        with self.assertRaisesRegex(KafkaBusError, "unavailable"):
            bus.health()

    def test_configuration_validation(self) -> None:
        KafkaBusConfig("127.0.0.1:9092", "highwall.events.v1")
        with self.assertRaisesRegex(ValueError, "bootstrap_servers"):
            KafkaBusConfig(" , ", "topic")
        with self.assertRaisesRegex(ValueError, "topic"):
            KafkaBusConfig("127.0.0.1:9092", "bad topic")
        with self.assertRaisesRegex(ValueError, "client_id"):
            KafkaBusConfig("127.0.0.1:9092", "topic", client_id="bad id")
        with self.assertRaisesRegex(ValueError, "must not override"):
            KafkaBusConfig(
                "127.0.0.1:9092",
                "topic",
                extra_config={"enable.idempotence": "false"},
            )

    def test_missing_optional_dependency_is_actionable(self) -> None:
        with patch.dict(sys.modules, {"confluent_kafka": None}):
            with self.assertRaisesRegex(KafkaBusError, "highwall-platform\\[bus\\]"):
                KafkaEventBus(KafkaBusConfig("127.0.0.1:9092", "topic"))


if __name__ == "__main__":
    unittest.main()
