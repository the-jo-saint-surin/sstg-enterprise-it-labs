"""Exercise the actual command-line process and bundled synthetic data."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent

class FileCLITests(unittest.TestCase):
    def test_fixture_report_exact_reproducible(self):
        cmd = [sys.executable, "-B", "sso_triage.py", "--tickets", "fixtures/tickets.json", "--logs", "fixtures/logs.json"]
        first = subprocess.run(cmd, cwd=ROOT, capture_output=True, check=True)
        second = subprocess.run(cmd, cwd=ROOT, capture_output=True, check=True)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(first.stdout, (ROOT/"expected_report.json").read_bytes())
        self.assertEqual(first.stderr, b"")
        data = json.loads(first.stdout)
        self.assertEqual(data["processed"], 14)
        self.assertEqual(len(data["warnings"]), 1)

    def test_fixture_categories(self):
        expected = json.loads((ROOT/"fixtures"/"expected_categories.json").read_text())
        report = json.loads((ROOT/"expected_report.json").read_text())
        self.assertEqual({r["ticket_id"]: r["category"] for r in report["results"]}, expected)

    def test_invalid_file_fails_without_partial_output(self):
        with tempfile.TemporaryDirectory() as td:
            invalid = Path(td)/"bad.json"
            invalid.write_text("{ not valid json", encoding="utf-8")
            output = Path(td)/"report.json"
            p = subprocess.run([sys.executable, "-B", "sso_triage.py", "--tickets", str(invalid),
                              "--logs", "fixtures/logs.json", "--output", str(output)], cwd=ROOT, capture_output=True)
            self.assertEqual(p.returncode, 2)
            self.assertFalse(output.exists())
