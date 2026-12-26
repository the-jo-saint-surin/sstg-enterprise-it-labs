from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from verify_offline_reports import CHECKS, VerificationError, canonical_json, compare, verify

class VerificationTests(unittest.TestCase):
    def test_json_key_order_and_format_are_ignored(self):
        result = compare(CHECKS[0], 1, '{"b":1,"a":true}', '{ "a": true, "b": 1 }')
        self.assertEqual(len(result), 64)

    def test_expected_endpoint_nonzero_exit_is_not_a_ci_failure(self):
        self.assertEqual(len(compare(CHECKS[0], 1, '{"ok":true}', '{"ok":true}')), 64)

    def test_wrong_exit_code_fails(self):
        with self.assertRaisesRegex(VerificationError, "UNEXPECTED_EXIT_CODE"):
            compare(CHECKS[0], 0, '{"ok":true}', '{"ok":true}')

    def test_changed_result_fails_without_emitting_contents(self):
        with self.assertRaisesRegex(VerificationError, r"^soc: REPORT_REGRESSION$"):
            compare(CHECKS[1], 0, '{"secret":"actual"}', '{"secret":"expected"}')

    def test_boolean_and_integer_mismatch_fails(self):
        with self.assertRaisesRegex(VerificationError, "REPORT_REGRESSION"):
            compare(CHECKS[1], 0, '{"result":true}', '{"result":1}')

    def test_invalid_input_rejected(self):
        for value in ("[]", "not json", '{"invalid":NaN}'):
            with self.subTest(value=value), self.assertRaisesRegex(VerificationError, "INVALID_JSON_REPORT"):
                canonical_json(value)

    def test_no_partial_success_if_fixture_process_outputs_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for check in CHECKS:
                directory = root / check.directory
                directory.mkdir()
                (directory / "expected_report.json").write_text('{"ok":true}', encoding="utf-8")
            failing = subprocess.CompletedProcess([], 1, '{"ok":true}', "unexpected raw details")
            with patch("verify_offline_reports.subprocess.run", return_value=failing):
                with self.assertRaisesRegex(VerificationError, r"^endpoint: UNEXPECTED_DIAGNOSTIC_OUTPUT$"):
                    verify(root)

if __name__ == "__main__":
    unittest.main()
