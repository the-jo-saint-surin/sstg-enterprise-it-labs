"""Run the actual CLI entry point; no live directory and no real credentials."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

CLI = Path(__file__).with_name("lifecycle.py")

class CLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.log = Path(self.temp.name) / "cli.jsonl"
        self.run_cli("init", "--actor", "iam-riley")

    def run_cli(self, *args, stdin=None, code=0):
        result = subprocess.run([sys.executable, str(CLI), "--journal", str(self.log), *args],
                                text=True, input=stdin, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result

    def change(self, cid, action, *fields):
        self.run_cli("request", action, "--actor", "hr-jules", "--change", cid,
                     "--user", "demo-101", *fields)
        dry = self.run_cli("apply", "--actor", "iam-riley", "--change", cid)
        self.assertEqual(json.loads(dry.stdout)["mode"], "DRY_RUN")
        ph = json.loads(dry.stdout)["plan_hash"]
        # Test harness supplies the explicit synthetic confirmation; the learner types it manually.
        approve = self.run_cli("approve", "--actor", "security-morgan", "--change", cid,
                               stdin=f"APPROVE {cid} {ph[:12]}\n")
        self.assertIn('"status": "APPROVED"', approve.stdout)
        applied = self.run_cli("apply", "--actor", "iam-riley", "--change", cid, "--execute")
        self.assertEqual(json.loads(applied.stdout)["status"], "APPLIED")

    def test_full_cli_lifecycle(self):
        self.change("CHG-1001", "joiner", "--name", "Demo Jordan", "--department", "operations")
        self.change("CHG-1002", "mover", "--department", "support")
        self.change("CHG-1003", "leaver")
        directory = json.loads(self.run_cli("directory", "--actor", "auditor-alex").stdout)
        user = directory["demo-101"]
        self.assertEqual(user["department"], "support")
        self.assertFalse(user["enabled"])
        self.assertEqual(user["groups"], [])
        self.assertEqual(user["active_sessions"], 0)
        audit = json.loads(self.run_cli("audit", "--actor", "auditor-alex").stdout)
        self.assertTrue(audit["hash_chain_verified"])
        self.assertEqual(audit["event_count"], 10)
        repeat = self.run_cli("apply", "--actor", "iam-riley", "--change", "CHG-1003", "--execute")
        self.assertEqual(json.loads(repeat.stdout)["status"], "ALREADY_APPLIED")

    def test_cli_unapproved_and_unauthorized(self):
        cid = "CHG-2001"
        self.run_cli("request", "joiner", "--actor", "hr-jules", "--change", cid,
                     "--user", "demo-101", "--name", "Demo Jordan", "--department", "operations")
        fail = self.run_cli("apply", "--actor", "iam-riley", "--change", cid, "--execute", code=1)
        self.assertIn("APPROVAL_REQUIRED", fail.stderr)
        fail = self.run_cli("approve", "--actor", "hr-jules", "--change", cid, code=1)
        self.assertIn("ACTOR_NOT_AUTHORIZED", fail.stderr)
        fail = self.run_cli("approve", "--actor", "security-morgan", "--change", cid, stdin="no\n", code=1)
        self.assertIn("HUMAN_CONFIRMATION_REQUIRED", fail.stderr)
        directory = json.loads(self.run_cli("directory", "--actor", "auditor-alex").stdout)
        self.assertNotIn("demo-101", directory)

if __name__ == "__main__":
    unittest.main()
