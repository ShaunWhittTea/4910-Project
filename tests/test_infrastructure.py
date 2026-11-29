import json
import logging
import os
import unittest
from unittest.mock import MagicMock, patch


os.environ.setdefault("DB_USER", "test-user")
os.environ.setdefault("DB_PASSWORD", "test-password")
os.environ.setdefault("DB_HOST", "localhost")
os.environ.setdefault("DB_NAME", "test-database")
os.environ.setdefault("SECRET_KEY", "test-secret-key")

import app as driver_app
from operational_logging import JsonOperationalFormatter


class InfrastructureTests(unittest.TestCase):
    def setUp(self):
        driver_app.app.config.update(TESTING=True, SECRET_KEY="test-secret-key")
        self.context = driver_app.app.app_context()
        self.context.push()
        self.client = driver_app.app.test_client()

    def tearDown(self):
        driver_app.db.session.remove()
        self.context.pop()

    def test_liveness_endpoint_and_request_identifier(self):
        response = self.client.get("/health/live")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "ok")
        self.assertEqual(len(response.headers["X-Request-ID"]), 32)

    def test_readiness_endpoint_checks_database(self):
        result = MagicMock()
        result.scalar_one.return_value = 1
        with patch.object(
            driver_app.db.session,
            "execute",
            return_value=result,
        ) as execute:
            response = self.client.get("/health/ready")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["database"], "connected")
        self.assertIn("SELECT 1", str(execute.call_args.args[0]))

    def test_readiness_endpoint_reports_database_failure(self):
        with (
            patch.object(
                driver_app.db.session,
                "execute",
                side_effect=RuntimeError("database unavailable"),
            ),
            patch.object(driver_app.db.session, "rollback") as rollback,
        ):
            response = self.client.get("/health/ready")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["database"], "unavailable")
        rollback.assert_called_once_with()

    def test_operational_logs_are_structured_json(self):
        record = logging.LogRecord(
            name="wide_load.operations",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="request_completed",
            args=(),
            exc_info=None,
        )
        record.request_id = "abc123"
        record.method = "GET"
        record.path = "/health/live"
        record.status_code = 200

        payload = json.loads(JsonOperationalFormatter().format(record))

        self.assertEqual(payload["message"], "request_completed")
        self.assertEqual(payload["request_id"], "abc123")
        self.assertEqual(payload["status_code"], 200)
        self.assertNotIn("form", payload)
        self.assertNotIn("cookie", payload)

    def test_audit_payload_removes_secrets_and_personal_data(self):
        with patch.object(
            driver_app.db.session,
            "execute",
            return_value=MagicMock(),
        ) as execute:
            driver_app.write_audit_log(
                category="ACCOUNT",
                actor_user_id=1,
                success=True,
                reason="Changed record for driver@example.test",
                detail={
                    "action": "PROFILE_CHECK",
                    "password": "NeverStoreThis!",
                    "email": "driver@example.test",
                    "shipping_address": "100 Private Road",
                    "nested": {
                        "access_token": "secret-token-value",
                        "result": "Contact driver@example.test",
                    },
                },
            )

        parameters = execute.call_args.args[1]
        detail = json.loads(parameters["detail"])
        self.assertEqual(detail["action"], "PROFILE_CHECK")
        self.assertNotIn("password", detail)
        self.assertNotIn("email", detail)
        self.assertNotIn("shipping_address", detail)
        self.assertNotIn("access_token", detail["nested"])
        self.assertEqual(detail["nested"]["result"], "Contact [REDACTED EMAIL]")
        self.assertNotIn("driver@example.test", parameters["reason"])


if __name__ == "__main__":
    unittest.main()
