"""Cloud access authentication tests; no external services or credentials required."""

import base64
import os
import unittest
from unittest.mock import patch

from alpha_harness.cloud_access import access_credentials, authorized, cloud_mode


class CloudAccessTests(unittest.TestCase):
    def test_local_install_does_not_require_website_credentials(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(cloud_mode())
            self.assertIsNone(access_credentials())
            self.assertTrue(authorized({}))

    def test_cloud_mode_fails_closed_without_both_credentials(self) -> None:
        with (
            patch.dict(os.environ, {"ALPHA_HARNESS_CLOUD": "1"}, clear=True),
            self.assertRaisesRegex(RuntimeError, "not both configured"),
        ):
            access_credentials()

    def test_valid_basic_credentials_are_accepted(self) -> None:
        token = base64.b64encode(b"hardik:correct horse battery staple").decode("ascii")
        env = {
            "ALPHA_HARNESS_CLOUD": "1",
            "ALPHA_HARNESS_ACCESS_USERNAME": "hardik",
            "ALPHA_HARNESS_ACCESS_PASSWORD": "correct horse battery staple",
        }
        with patch.dict(os.environ, env, clear=True):
            self.assertTrue(authorized({"authorization": f"Basic {token}"}))

    def test_invalid_and_missing_credentials_are_rejected(self) -> None:
        env = {
            "ALPHA_HARNESS_CLOUD": "1",
            "ALPHA_HARNESS_ACCESS_USERNAME": "hardik",
            "ALPHA_HARNESS_ACCESS_PASSWORD": "right-password",
        }
        wrong = base64.b64encode(b"hardik:wrong-password").decode("ascii")
        with patch.dict(os.environ, env, clear=True):
            self.assertFalse(authorized({}))
            self.assertFalse(authorized({"authorization": f"Basic {wrong}"}))
            self.assertFalse(authorized({"authorization": "Bearer not-basic"}))

    def test_username_cannot_contain_basic_auth_separator(self) -> None:
        env = {
            "ALPHA_HARNESS_CLOUD": "1",
            "ALPHA_HARNESS_ACCESS_USERNAME": "bad:name",
            "ALPHA_HARNESS_ACCESS_PASSWORD": "password",
        }
        with (
            patch.dict(os.environ, env, clear=True),
            self.assertRaisesRegex(RuntimeError, "must not contain a colon"),
        ):
            access_credentials()


if __name__ == "__main__":
    unittest.main()
