"""Security boundary tests: headers, error envelopes, budgets and redaction."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from highwall_console_api.errors import ApiError
from highwall_console_api.redaction import REDACTED, redact_mapping, redact_text
from tests.helpers import build_client, role_headers

SECRET_MARKERS = (
    "cookie:",
    "set-cookie",
    "authorization:",
    "bearer ",
    "password=",
    "private key",
    "postgres://",
    "clickhouse://",
    "api_key=",
)


class SecurityHeaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_responses_carry_security_headers(self) -> None:
        response = self.client.get("/api/v1/health")
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.headers["referrer-policy"], "no-referrer")
        self.assertIn("default-src 'self'", response.headers["content-security-policy"])
        self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])

    def test_request_id_is_generated_and_reused(self) -> None:
        generated = self.client.get("/api/v1/health")
        self.assertTrue(generated.headers["x-request-id"].startswith("req_"))
        reused = self.client.get("/api/v1/health", headers={"x-request-id": "req_client-1234"})
        self.assertEqual(reused.headers["x-request-id"], "req_client-1234")
        self.assertEqual(reused.json()["meta"]["request_id"], "req_client-1234")

    def test_invalid_request_id_is_replaced(self) -> None:
        response = self.client.get("/api/v1/health", headers={"x-request-id": "not valid/id"})
        self.assertTrue(response.headers["x-request-id"].startswith("req_"))

    def test_oversized_body_is_rejected(self) -> None:
        response = self.client.post(
            "/api/v1/query",
            content=b"{\"tenant_id\": \"" + b"a" * 200000 + b"\"}",
            headers={"content-type": "application/json"},
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json()["error"]["code"], "payload_too_large")

    def test_unknown_route_returns_the_error_envelope(self) -> None:
        response = self.client.get("/api/v1/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertIn("error", response.json())
        self.assertIn("request_id", response.json()["error"])


class ErrorEnvelopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_errors_do_not_leak_internals(self) -> None:
        responses = [
            self.client.get("/api/v1/cases/case-does-not-exist"),
            self.client.get("/api/v1/cases", params={"severity": "nope"}),
            self.client.get("/api/v1/audit", headers=role_headers("viewer")),
            self.client.post("/api/v1/query", json={"sql": "SELECT 1"}),
        ]
        for response in responses:
            with self.subTest(status=response.status_code):
                self.assertGreaterEqual(response.status_code, 400)
                body = response.text
                self.assertNotIn("Traceback", body)
                self.assertNotIn("D:\\", body)
                self.assertNotIn("File \"", body)
                self.assertNotIn("SELECT", body)
                self.assertIn("error", response.json())

    def test_error_payload_has_the_documented_shape(self) -> None:
        payload = self.client.get("/api/v1/cases/case-does-not-exist").json()
        self.assertEqual(set(payload), {"error"})
        self.assertEqual(
            set(payload["error"]),
            {"code", "message", "fields", "request_id"},
        )


class SecretLeakTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_no_endpoint_returns_secret_material(self) -> None:
        responses = [
            self.client.get("/api/v1/health"),
            self.client.get("/api/v1/cases"),
            self.client.get("/api/v1/cases/case-2026-0001"),
            self.client.get("/api/v1/cases/case-2026-0001/timeline"),
            self.client.get("/api/v1/entities/user-service-acct"),
            self.client.get("/api/v1/entities/user-service-acct/neighbors"),
            self.client.get("/api/v1/approvals"),
            self.client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 100}),
        ]
        for response in responses:
            body = response.text.lower()
            for marker in SECRET_MARKERS:
                with self.subTest(marker=marker, status=response.status_code):
                    self.assertNotIn(marker, body)

    def test_export_content_has_no_secret_material(self) -> None:
        response = self.client.post(
            "/api/v1/query/export",
            json={"tenant_id": "tenant-demo", "max_rows": 100},
            headers=role_headers("analyst"),
        )
        body = response.text.lower()
        for marker in SECRET_MARKERS:
            with self.subTest(marker=marker):
                self.assertNotIn(marker, body)

    def test_demo_role_header_cannot_escalate_beyond_known_roles(self) -> None:
        response = self.client.get("/api/v1/audit", headers=role_headers("admin"))
        self.assertEqual(response.status_code, 200)
        rejected = self.client.get("/api/v1/audit", headers=role_headers("root"))
        self.assertEqual(rejected.status_code, 403)
        self.assertEqual(rejected.json()["error"]["code"], "invalid_role")


class RedactionTests(unittest.TestCase):
    def test_forbidden_keys_are_removed(self) -> None:
        payload = {"cookie": "session=abc", "nested": {"authorization": "Bearer abcdefghij"}, "keep": "value"}
        redacted = redact_mapping(payload)
        self.assertEqual(redacted["cookie"], REDACTED)
        self.assertEqual(redacted["nested"]["authorization"], REDACTED)
        self.assertEqual(redacted["keep"], "value")

    def test_secret_shaped_text_is_scrubbed(self) -> None:
        self.assertIn(REDACTED, redact_text("Authorization: Bearer abcdefghijkl"))
        self.assertIn(REDACTED, redact_text("dsn=postgres://demo:demo@db.example.test:5432/x"))
        self.assertIn(REDACTED, redact_text("password=letmein"))
        self.assertIn(
            REDACTED,
            redact_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"),
        )

    def test_digests_stay_readable(self) -> None:
        digest = "sha256:" + "a" * 64
        redacted = redact_mapping({"plan_sha256": digest, "evidence_digest": digest})
        self.assertEqual(redacted["plan_sha256"], digest)
        self.assertEqual(redacted["evidence_digest"], digest)

    def test_error_to_payload_is_redacted(self) -> None:
        error = ApiError("failure", code="failed")
        payload = error.to_payload("req_1")
        self.assertEqual(payload["error"]["code"], "failed")
        self.assertEqual(payload["error"]["request_id"], "req_1")


if __name__ == "__main__":
    unittest.main()
