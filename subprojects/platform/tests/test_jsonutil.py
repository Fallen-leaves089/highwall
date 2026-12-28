from __future__ import annotations

import unittest

from highwall_platform.jsonutil import (
    JsonValidationError,
    canonical_json,
    loads_strict,
    validate_json_value,
)


class JsonUtilTests(unittest.TestCase):
    def test_duplicate_key_and_invalid_json_are_rejected(self) -> None:
        with self.assertRaisesRegex(JsonValidationError, "duplicate"):
            loads_strict('{"a":1,"a":2}')
        with self.assertRaisesRegex(JsonValidationError, "invalid JSON"):
            loads_strict("{")
        with self.assertRaisesRegex(JsonValidationError, "numeric constant"):
            loads_strict('{"value":NaN}')

    def test_canonical_json_rejects_nan(self) -> None:
        with self.assertRaises(ValueError):
            canonical_json({"value": float("nan")})

    def test_validate_json_value_rejects_bad_structures(self) -> None:
        validate_json_value({"ok": ["value", 1, True, None]}, field="value")
        with self.assertRaisesRegex(JsonValidationError, "nesting"):
            validate_json_value({"a": {"b": {"c": {"d": {"e": 1}}}}}, field="value", max_depth=2)
        with self.assertRaisesRegex(JsonValidationError, "too many"):
            validate_json_value({"a": 1, "b": 2}, field="value", max_items=1)
        with self.assertRaisesRegex(JsonValidationError, "oversized"):
            validate_json_value("abcdef", field="value", max_string=3)
        with self.assertRaisesRegex(JsonValidationError, "control"):
            validate_json_value("bad\x00value", field="value")
        with self.assertRaisesRegex(JsonValidationError, "non-JSON"):
            validate_json_value(object(), field="value")
        with self.assertRaisesRegex(JsonValidationError, "non-finite"):
            validate_json_value(float("inf"), field="value")
        with self.assertRaisesRegex(JsonValidationError, "out-of-range"):
            validate_json_value(2**64, field="value")
        with self.assertRaisesRegex(JsonValidationError, "object key"):
            validate_json_value({1: "value"}, field="value")


if __name__ == "__main__":
    unittest.main()
