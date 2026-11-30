import os
import unittest
from unittest.mock import MagicMock, patch


os.environ.setdefault("DB_USER", "test-user")
os.environ.setdefault("DB_PASSWORD", "test-password")
os.environ.setdefault("DB_HOST", "localhost")
os.environ.setdefault("DB_NAME", "test-database")
os.environ.setdefault("SECRET_KEY", "test-secret-key")

import app as driver_app


def mapping_first(row):
    result = MagicMock()
    result.mappings.return_value.first.return_value = row
    return result


class SponsorRemovalAlertTests(unittest.TestCase):
    def setUp(self):
        driver_app.app.config.update(TESTING=True, SECRET_KEY="test-secret-key")
        self.context = driver_app.app.app_context()
        self.context.push()
        self.client = driver_app.app.test_client()
        with self.client.session_transaction() as login_session:
            login_session["user_id"] = 90
            login_session["role"] = "SPONSOR"
            login_session["sponsor_org_id"] = 7

    def tearDown(self):
        driver_app.db.session.remove()
        self.context.pop()

    def test_sponsor_removal_creates_mandatory_driver_alert(self):
        driver = {
            "user_id": 42,
            "selected_sponsor_org_id": 8,
            "sponsor_name": "Safe Freight",
        }

        with (
            patch.object(
                driver_app.db.session,
                "execute",
                side_effect=[mapping_first(driver), MagicMock()],
            ) as execute,
            patch.object(
                driver_app,
                "create_driver_notification",
            ) as create_notification,
            patch.object(driver_app, "write_audit_log") as write_audit,
            patch.object(driver_app.db.session, "commit") as commit,
        ):
            response = self.client.post("/sponsor/drivers/42/remove")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/sponsor/drivers"))
        commit.assert_called_once_with()

        update_query = str(execute.call_args_list[1].args[0])
        self.assertIn("status = 'REMOVED'", update_query)
        self.assertEqual(
            execute.call_args_list[1].args[1],
            {"driver_user_id": 42, "sponsor_org_id": 7},
        )

        create_notification.assert_called_once_with(
            driver_user_id=42,
            sponsor_org_id=7,
            notification_type="SPONSOR_REMOVAL",
            title="Sponsor membership ended",
            message=(
                "Safe Freight removed you from its sponsor program. "
                "Your other sponsor programs are unchanged."
            ),
        )
        audit_detail = write_audit.call_args.kwargs["detail"]
        self.assertEqual(audit_detail["action"], "SPONSOR_MEMBERSHIP_REMOVED")
        self.assertTrue(audit_detail["mandatory_alert_created"])


if __name__ == "__main__":
    unittest.main()
