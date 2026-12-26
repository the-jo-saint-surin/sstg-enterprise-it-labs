import contextlib
import io
import subprocess
import unittest
from unittest.mock import patch

from verify_public_boundary import is_forbidden, main

class BoundaryTests(unittest.TestCase):
    def test_expected_public_paths(self):
        for name in ["README.md", ".github/workflows/sstg-offline-ci.yml",
                     "identity-lifecycle/test_cli.py", "soc-alert-triage/fixtures/signins.json",
                     "endpoint-health-audit/expected_report.json", ".env.example"]:
            with self.subTest(name=name):
                self.assertFalse(is_forbidden(name))

    def test_private_path_types(self):
        for name in ["private/CONFIG.PRIVATE.JSON", "sstg-entra-readonly-integration/inventory.py",
                     "directory/.env", ".env.local", "creds.key", "cache/token.json",
                     "identity-lifecycle/demo_directory.jsonl"]:
            with self.subTest(name=name):
                self.assertTrue(is_forbidden(name))

    def test_guard_redacts_prohibited_path(self):
        fake = subprocess.CompletedProcess([], 0, b"private/SECRET.pem\0README.md\0", b"")
        with patch("verify_public_boundary.subprocess.run", return_value=fake), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(), 1)
        self.assertIn("1 prohibited", err.getvalue())
        self.assertNotIn("SECRET.pem", err.getvalue())

    def test_empty_index_fails(self):
        fake = subprocess.CompletedProcess([], 0, b"", b"")
        with patch("verify_public_boundary.subprocess.run", return_value=fake), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(), 1)

if __name__ == "__main__":
    unittest.main()
