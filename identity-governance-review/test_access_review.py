"""Unit and actual CLI tests for the offline campaign."""
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
from access_review import APPROVER, ReviewError, load, scan, template, plan, approve, approval_phrase

ROOT = Path(__file__).parent
FIX = ROOT / "fixtures"
CAMPAIGN = FIX / "campaign.json"
DECISIONS = FIX / "sample_reviewer_decisions.json"

class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.campaign = load(CAMPAIGN)
        self.decisions = load(DECISIONS)

    def change(self, aid, **kwargs):
        row = next(d for d in self.decisions["decisions"] if d["assignment_id"] == aid)
        row.update(kwargs)

    def test_expected_scan_and_findings(self):
        result = scan(self.campaign)
        self.assertEqual(result, load(FIX / "expected_scan.json"))
        self.assertEqual(result["assignment_count"], 11)
        self.assertEqual(result["flagged_assignment_count"], 10)
        self.assertEqual(result["risk_counts"], {"STALE_ACCESS": 2, "SOD_CONFLICT": 2, "INACTIVE_SUBJECT": 1,
            "INHERITED_ACCESS": 1, "ORPHANED_SUBJECT": 1, "OVERPRIVILEGED": 1, "OWNER_UNKNOWN": 1,
            "PRIVILEGED_ENTITLEMENT": 1, "USAGE_UNKNOWN": 1})

    def test_unknown_usage_is_not_stale(self):
        row = next(x for x in scan(self.campaign)["assignments"] if x["assignment_id"] == "ASG-007")
        self.assertEqual(row["flags"], ["USAGE_UNKNOWN"])
        self.assertIsNone(row["days_since_observed_use"])
        self.assertEqual(row["recommendation"], "ESCALATE")

    def test_orphaned_membership_escalates(self):
        row = next(x for x in scan(self.campaign)["assignments"] if x["assignment_id"] == "ASG-009")
        self.assertIn("ORPHANED_SUBJECT", row["flags"])
        self.assertEqual(row["user_status"], "UNKNOWN")
        self.change("ASG-009", decision="REMOVE")
        with self.assertRaisesRegex(ReviewError, "ESCALATION_REQUIRED"):
            plan(self.campaign, self.decisions)

    def test_expected_plan_and_proposed_removals_only(self):
        before = deepcopy(self.campaign)
        draft = plan(self.campaign, self.decisions)
        self.assertEqual(draft, load(FIX / "expected_draft_plan.json"))
        self.assertEqual(draft["counts"], {"keep": 2, "remove": 4, "escalate": 5})
        self.assertEqual([r["assignment_id"] for r in draft["proposed_removals"]], ["ASG-002","ASG-003","ASG-005","ASG-006"])
        self.assertEqual(draft["unresolved_sod_conflicts"], [])
        self.assertEqual(draft["directory_writes"], 0)
        self.assertEqual(before, self.campaign)

    def test_duplicate_or_unknown_entitlement_fails(self):
        self.campaign["assignments"][0]["entitlement_id"] = "grp-unknown"
        with self.assertRaisesRegex(ReviewError, "UNKNOWN_ENTITLEMENT"):
            scan(self.campaign)
        self.campaign = load(CAMPAIGN)
        duplicate = deepcopy(self.campaign["assignments"][0]); duplicate["id"] = "ASG-099"
        self.campaign["assignments"].append(duplicate)
        with self.assertRaisesRegex(ReviewError, "DUPLICATE_MEMBERSHIP"):
            scan(self.campaign)
        duplicate["id"] = "ASG-001"
        with self.assertRaisesRegex(ReviewError, "DUPLICATE_ASSIGNMENT_ID"):
            scan(self.campaign)

    def test_invalid_dates_and_missing_fields(self):
        self.campaign["assignments"][0]["last_used_at"] = "2027-01-01"
        with self.assertRaisesRegex(ReviewError, "USAGE_DATE_OUT_OF_RANGE"):
            scan(self.campaign)
        self.campaign["assignments"][0]["last_used_at"] = "2026-02-30"
        with self.assertRaisesRegex(ReviewError, "INVALID_DATE"):
            scan(self.campaign)
        self.campaign["assignments"][0].pop("last_used_at")
        with self.assertRaisesRegex(ReviewError, "INVALID_ASSIGNMENT_FIELDS"):
            scan(self.campaign)

    def test_bad_json_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as d:
            file = Path(d) / "bad.json"
            file.write_text('{"id":1,"id":2}')
            with self.assertRaisesRegex(ReviewError, "DUPLICATE_JSON_KEY"):
                load(file)
            file.write_text('{')
            with self.assertRaisesRegex(ReviewError, "INVALID_JSON"):
                load(file)

    def test_missing_or_unknown_review(self):
        self.decisions["decisions"].pop()
        with self.assertRaisesRegex(ReviewError, "INCOMPLETE_ATTESTATION"):
            plan(self.campaign, self.decisions)
        self.decisions["decisions"].append({"assignment_id":"ASG-999","reviewer":"reviewer-ops","decision":"KEEP","justification":"Unknown assignment cannot be reviewed."})
        with self.assertRaisesRegex(ReviewError, "UNKNOWN_DECISION_ASSIGNMENT"):
            plan(self.campaign, self.decisions)

    def test_wrong_reviewer_or_missing_reason(self):
        self.change("ASG-001", reviewer="reviewer-finance")
        with self.assertRaisesRegex(ReviewError, "REVIEWER_NOT_AUTHORIZED"):
            plan(self.campaign, self.decisions)
        self.change("ASG-001", reviewer="reviewer-ops", justification="")
        with self.assertRaisesRegex(ReviewError, "JUSTIFICATION_REQUIRED"):
            plan(self.campaign, self.decisions)

    def test_unknown_or_sensitive_access_never_removal(self):
        for aid in ("ASG-007","ASG-008","ASG-009","ASG-010","ASG-011"):
            with self.subTest(aid=aid):
                self.decisions = load(DECISIONS)
                self.change(aid, decision="REMOVE")
                with self.assertRaisesRegex(ReviewError, "ESCALATION_REQUIRED"):
                    plan(self.campaign, self.decisions)

    def test_inactive_or_overprivileged_keep_rejected(self):
        for aid in ("ASG-002","ASG-006"):
            with self.subTest(aid=aid):
                self.decisions = load(DECISIONS)
                self.change(aid, decision="KEEP")
                with self.assertRaisesRegex(ReviewError, "KEEP_NOT_ALLOWED"):
                    plan(self.campaign, self.decisions)

    def test_sod_must_remove_or_explicitly_escalate(self):
        self.change("ASG-005", decision="KEEP")
        with self.assertRaisesRegex(ReviewError, "SOD_UNRESOLVED"):
            plan(self.campaign, self.decisions)
        self.change("ASG-005", decision="ESCALATE")
        draft = plan(self.campaign, self.decisions)
        self.assertEqual(len(draft["unresolved_sod_conflicts"]), 1)
        self.assertEqual(draft["counts"]["remove"], 3)

    def test_stale_snapshot_binding(self):
        self.campaign["as_of"] = "2026-12-02"
        with self.assertRaisesRegex(ReviewError, "STALE_REVIEW_SNAPSHOT"):
            plan(self.campaign, self.decisions)

    def test_independent_approval_phrase_and_hash_binding(self):
        draft = plan(self.campaign, self.decisions)
        phrase = approval_phrase(draft)
        with self.assertRaisesRegex(ReviewError, "APPROVER_NOT_AUTHORIZED"):
            approve(self.campaign, self.decisions, "reviewer-finance", phrase)
        with self.assertRaisesRegex(ReviewError, "HUMAN_CONFIRMATION_REQUIRED"):
            approve(self.campaign, self.decisions, APPROVER, "yes")
        approved = approve(self.campaign, self.decisions, APPROVER, phrase, draft["plan_sha256"])
        self.assertEqual(approved["status"], "APPROVED_PLAN_ONLY_NOT_EXECUTED")
        self.assertEqual(approved["directory_writes"], 0)
        self.change("ASG-001", justification="Different documented business need; review again.")
        with self.assertRaisesRegex(ReviewError, "PLAN_CHANGED_REVIEW_AGAIN"):
            approve(self.campaign, self.decisions, APPROVER, phrase, draft["plan_sha256"])
        with self.assertRaisesRegex(ReviewError, "HUMAN_CONFIRMATION_REQUIRED"):
            approve(self.campaign, self.decisions, APPROVER, phrase)

    def test_template_explicitly_blank(self):
        draft = template(self.campaign)
        self.assertTrue(all(not d["decision"] and not d["justification"] for d in draft["decisions"]))
        with self.assertRaisesRegex(ReviewError, "INVALID_DECISION"):
            plan(self.campaign, draft)

class CLITests(unittest.TestCase):
    def cli(self, *args, input=None, status=0):
        p = subprocess.run([sys.executable, "-B", str(ROOT/"access_review.py"), *map(str,args)],
                           input=input, text=True, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, status, p.stdout + p.stderr)
        return p

    def test_cli_expected_scan_and_review(self):
        self.assertEqual(json.loads(self.cli("scan").stdout), load(FIX/"expected_scan.json"))
        self.assertEqual(json.loads(self.cli("review", "--decisions", DECISIONS).stdout), load(FIX/"expected_draft_plan.json"))

    def test_cli_approval_output_only_and_no_overwrite(self):
        draft = json.loads(self.cli("review", "--decisions", DECISIONS).stdout)
        before_fixture = CAMPAIGN.read_bytes(); before_decisions = DECISIONS.read_bytes()
        with tempfile.TemporaryDirectory() as d:
            target = Path(d)/"approved.json"
            args = ("approve", "--decisions", DECISIONS, "--output", target)
            self.cli(*args, "--actor", "reviewer-ops", input=approval_phrase(draft)+"\n", status=1)
            self.cli(*args, "--actor", APPROVER, input="no\n", status=1)
            self.assertFalse(target.exists())
            self.cli(*args, "--actor", APPROVER, input=approval_phrase(draft)+"\n")
            approved = load(target)
            self.assertEqual(approved["status"], "APPROVED_PLAN_ONLY_NOT_EXECUTED")
            self.assertEqual(approved["plan_sha256"], draft["plan_sha256"])
            self.assertEqual(approved["directory_writes"], 0)
            before = target.read_bytes()
            self.cli(*args, "--actor", APPROVER, input=approval_phrase(draft)+"\n", status=1)
            self.assertEqual(target.read_bytes(), before)
        self.assertEqual(CAMPAIGN.read_bytes(), before_fixture)
        self.assertEqual(DECISIONS.read_bytes(), before_decisions)

if __name__ == "__main__":
    unittest.main()
