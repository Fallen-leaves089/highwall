"""Runtime configuration tests."""

from __future__ import annotations

import unittest

from highwall_console_api.config import Settings, SettingsError
from tests.helpers import FIXTURE_DIR


class SettingsTests(unittest.TestCase):
    def test_demo_mode_is_the_default(self) -> None:
        settings = Settings.from_env({})
        self.assertEqual(settings.mode, "demo")
        self.assertTrue(settings.demo_mode)
        self.assertEqual(settings.host, "127.0.0.1")
        self.assertFalse(settings.replay_enabled)
        self.assertEqual(settings.demo_tenant, "tenant-demo")

    def test_demo_mode_rejects_a_remote_listener(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env({"WORKBENCH_MODE": "demo", "WORKBENCH_API_LISTEN": "0.0.0.0"})

    def test_live_mode_requires_a_trusted_identity_header(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env({"WORKBENCH_MODE": "live"})

    def test_live_mode_accepts_a_complete_configuration(self) -> None:
        settings = Settings.from_env(
            {
                "WORKBENCH_MODE": "live",
                "WORKBENCH_TRUSTED_IDENTITY_HEADER": "x-forwarded-user",
                "WORKBENCH_CLICKHOUSE_URL": "http://127.0.0.1:8123",
                "WORKBENCH_POSTGRES_DSN": "postgresql://highwall@127.0.0.1/highwall",
            }
        )
        self.assertEqual(settings.mode, "live")
        self.assertFalse(settings.demo_mode)
        self.assertEqual(settings.trusted_identity_header, "x-forwarded-user")

    def test_live_mode_requires_clickhouse_and_postgres_configuration(self) -> None:
        base = {
            "WORKBENCH_MODE": "live",
            "WORKBENCH_TRUSTED_IDENTITY_HEADER": "x-forwarded-user",
        }
        with self.assertRaises(SettingsError):
            Settings.from_env(base)
        with self.assertRaises(SettingsError):
            Settings.from_env({**base, "WORKBENCH_CLICKHOUSE_URL": "http://127.0.0.1:8123"})
        with self.assertRaises(SettingsError):
            Settings.from_env({**base, "WORKBENCH_POSTGRES_DSN": "postgresql://example/db"})

    def test_highwall_storage_environment_names_are_accepted(self) -> None:
        settings = Settings.from_env(
            {
                "WORKBENCH_MODE": "live",
                "WORKBENCH_TRUSTED_IDENTITY_HEADER": "x-forwarded-user",
                "HIGHWALL_CLICKHOUSE_URL": "http://127.0.0.1:8123",
                "HIGHWALL_POSTGRES_DSN": "postgresql://highwall@127.0.0.1/highwall",
            }
        )
        self.assertEqual(settings.clickhouse_endpoint, "http://127.0.0.1:8123")
        self.assertEqual(settings.postgres_dsn, "postgresql://highwall@127.0.0.1/highwall")

    def test_live_mode_requires_the_atomic_audit_dsn_to_match_postgres(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env(
                {
                    "WORKBENCH_MODE": "live",
                    "WORKBENCH_TRUSTED_IDENTITY_HEADER": "x-forwarded-user",
                    "WORKBENCH_CLICKHOUSE_URL": "http://127.0.0.1:8123",
                    "WORKBENCH_POSTGRES_DSN": "postgresql://highwall@127.0.0.1/highwall",
                    "WORKBENCH_AUDIT_DSN": "postgresql://audit@127.0.0.1/audit",
                }
            )

    def test_live_mode_does_not_read_the_fixture_directory(self) -> None:
        settings = Settings.from_env(
            {
                "WORKBENCH_MODE": "live",
                "WORKBENCH_TRUSTED_IDENTITY_HEADER": "x-forwarded-user",
                "WORKBENCH_FIXTURE_DIR": str(FIXTURE_DIR / "does-not-exist"),
                "WORKBENCH_CLICKHOUSE_URL": "http://127.0.0.1:8123",
                "WORKBENCH_POSTGRES_DSN": "postgresql://highwall@127.0.0.1/highwall",
            }
        )
        self.assertEqual(settings.mode, "live")

    def test_the_session_secret_is_not_part_of_the_configuration(self) -> None:
        """The BFF owns the session cookie, so the service ignores the value."""

        settings = Settings.from_env({"WORKBENCH_SESSION_SECRET": "x" * 40})
        self.assertEqual(settings.mode, "demo")
        self.assertFalse(hasattr(settings, "session_secret"))

    def test_unknown_mode_is_rejected(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env({"WORKBENCH_MODE": "staging"})

    def test_invalid_port_is_rejected(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env({"WORKBENCH_API_PORT": "not-a-port"})
        with self.assertRaises(SettingsError):
            Settings.from_env({"WORKBENCH_API_PORT": "70000"})

    def test_missing_fixture_directory_is_rejected(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env({"WORKBENCH_FIXTURE_DIR": str(FIXTURE_DIR / "missing")})

    def test_fixture_directory_override_is_used(self) -> None:
        settings = Settings.from_env({"WORKBENCH_FIXTURE_DIR": str(FIXTURE_DIR)})
        self.assertEqual(settings.fixture_dir, FIXTURE_DIR.resolve())

    def test_a_wildcard_origin_is_rejected(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env({"WORKBENCH_ALLOWED_ORIGINS": "*"})

    def test_origins_are_parsed_into_a_list(self) -> None:
        settings = Settings.from_env(
            {"WORKBENCH_ALLOWED_ORIGINS": "https://a.example.test, https://b.example.test"}
        )
        self.assertEqual(
            settings.allowed_origins,
            ("https://a.example.test", "https://b.example.test"),
        )

    def test_demo_response_executor_can_be_simulated(self) -> None:
        settings = Settings.from_env({"WORKBENCH_RESPONSE_EXECUTOR": "simulated"})
        self.assertEqual(settings.response_executor, "simulated")

    def test_unknown_response_executor_is_rejected(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env({"WORKBENCH_RESPONSE_EXECUTOR": "arbitrary-shell"})

    def test_live_mode_rejects_the_simulated_response_executor(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env(
                {
                    "WORKBENCH_MODE": "live",
                    "WORKBENCH_TRUSTED_IDENTITY_HEADER": "x-forwarded-user",
                    "WORKBENCH_CLICKHOUSE_URL": "http://127.0.0.1:8123",
                    "WORKBENCH_POSTGRES_DSN": "postgresql://highwall@127.0.0.1/highwall",
                    "WORKBENCH_RESPONSE_EXECUTOR": "simulated",
                }
            )

    def test_detection_database_can_be_configured(self) -> None:
        settings = Settings.from_env({"WORKBENCH_DETECTION_DATABASE": "runtime/detections.sqlite3"})
        self.assertIsNotNone(settings.detection_database)
        self.assertEqual(settings.detection_database.name, "detections.sqlite3")

    def test_intel_database_can_be_configured(self) -> None:
        settings = Settings.from_env({"WORKBENCH_INTEL_DATABASE": "runtime/intel.sqlite3"})
        self.assertIsNotNone(settings.intel_database)
        self.assertEqual(settings.intel_database.name, "intel.sqlite3")

    def test_vulnerability_database_can_be_configured(self) -> None:
        settings = Settings.from_env(
            {"WORKBENCH_VULNERABILITY_DATABASE": "runtime/vulnerabilities.sqlite3"}
        )
        self.assertIsNotNone(settings.vulnerability_database)
        self.assertEqual(settings.vulnerability_database.name, "vulnerabilities.sqlite3")


if __name__ == "__main__":
    unittest.main()
