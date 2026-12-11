from __future__ import annotations

import json
import unittest
from importlib.resources import files

from highwall_platform.event import _REQUIRED_FIELDS, EVENT_CLASSES, SCHEMA_VERSION


class EventSchemaTests(unittest.TestCase):
    def test_schema_matches_runtime_contract(self) -> None:
        schema_text = (
            files("highwall_platform")
            .joinpath("schemas/highwall.apt.event.v1.schema.json")
            .read_text(encoding="utf-8")
        )
        schema = json.loads(schema_text)
        self.assertEqual(schema["properties"]["schema_version"]["const"], SCHEMA_VERSION)
        self.assertEqual(set(schema["required"]), set(_REQUIRED_FIELDS))
        self.assertEqual(set(schema["properties"]["event_class"]["enum"]), set(EVENT_CLASSES))
        self.assertFalse(schema["additionalProperties"])


if __name__ == "__main__":
    unittest.main()
