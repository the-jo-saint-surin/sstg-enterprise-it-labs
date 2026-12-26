"""Standard-library unit/integration tests; all data is synthetic."""
from pathlib import Path
import json
import tempfile
import unittest
from lifecycle import Lab, LabError, ROLE_GROUPS

HR, SEC, IAM, AUD = "hr-jules", "security-morgan", "iam-riley", "auditor-alex"

def intent(action, user="demo-101", department=None, name=None):
    return {"action": action, "user": user, "department": department, "display_name": name}

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "lab.jsonl"
        self.lab = Lab(self.path)
        self.lab.init(IAM)

    def request(self, cid, change):
        self.lab.request(HR, cid, change)

    def confirmation(self, cid):
        ph = self.lab.read(AUD, changes=True)[cid]["plan_hash"]
        return "APPROVE " + cid + " " + ph[:12]

    def approve(self, cid):
        self.lab.approve(SEC, cid, self.confirmation(cid))

    def execute(self, cid, change):
        self.request(cid, change)
        self.approve(cid)
        return self.lab.apply(IAM, cid, True)

    def test_dry_run_and_unapproved_apply(self):
        before = self.lab.read(AUD)
        self.request("CHG-1001", intent("joiner", department="support", name="Demo New"))
        self.assertEqual(self.lab.apply(IAM, "CHG-1001")["mode"], "DRY_RUN")
        self.assertEqual(before, self.lab.read(AUD))
        with self.assertRaisesRegex(LabError, "APPROVAL_REQUIRED"):
            self.lab.apply(IAM, "CHG-1001", True)
        self.assertEqual(before, self.lab.read(AUD))

    def test_unauthorized_actors(self):
        before = self.lab.read(AUD)
        change = intent("joiner", department="support", name="Demo New")
        with self.assertRaisesRegex(LabError, "ACTOR_NOT_AUTHORIZED"):
            self.lab.request(AUD, "CHG-1001", change)
        self.request("CHG-1001", change)
        with self.assertRaisesRegex(LabError, "ACTOR_NOT_AUTHORIZED"):
            self.lab.approve(HR, "CHG-1001", self.confirmation("CHG-1001"))
        self.approve("CHG-1001")
        for actor in (HR, SEC, AUD, "unknown"):
            with self.assertRaisesRegex(LabError, "ACTOR_NOT_AUTHORIZED"):
                self.lab.apply(actor, "CHG-1001", True)
        self.assertEqual(before, self.lab.read(AUD))
        self.assertTrue(any(e["kind"] == "rejected" for e in self.lab.read(AUD, audit=True)["events"]))

    def test_confirmation_must_match_plan(self):
        self.request("CHG-1001", intent("joiner", department="support", name="Demo New"))
        for wrong in ("", "yes", "APPROVE CHG-1002 deadbeef0000"):
            with self.assertRaisesRegex(LabError, "HUMAN_CONFIRMATION_REQUIRED"):
                self.lab.approve(SEC, "CHG-1001", wrong)
        self.assertEqual(self.lab.read(AUD, changes=True)["CHG-1001"]["status"], "PENDING")

    def test_joiner_mover_leaver(self):
        self.execute("CHG-1001", intent("joiner", department="operations", name="Demo New"))
        user = self.lab.read(AUD)["demo-101"]
        self.assertEqual(user["groups"], list(ROLE_GROUPS["operations"]))
        self.assertTrue(user["enabled"])
        self.execute("CHG-1002", intent("mover", department="support"))
        user = self.lab.read(AUD)["demo-101"]
        self.assertEqual(user["groups"], list(ROLE_GROUPS["support"]))
        self.assertNotIn("lab-operations-read", user["groups"])
        self.execute("CHG-1003", intent("leaver"))
        user = self.lab.read(AUD)["demo-101"]
        self.assertFalse(user["enabled"])
        self.assertEqual(user["groups"], [])
        self.assertEqual(user["active_sessions"], 0)
        self.assertEqual(user["upn"], "demo-101@lab.invalid")

    def test_leaver_revokes_seed_sessions(self):
        self.assertEqual(self.lab.read(AUD)["demo-001"]["active_sessions"], 2)
        self.execute("CHG-1001", intent("leaver", user="demo-001"))
        self.assertEqual(self.lab.read(AUD)["demo-001"]["active_sessions"], 0)
        self.assertFalse(self.lab.read(AUD)["demo-001"]["enabled"])

    def test_duplicate_idempotency_and_conflict(self):
        change = intent("joiner", department="operations", name="Demo New")
        self.request("CHG-1001", change)
        self.assertTrue(self.lab.request(HR, "CHG-1001", change)["idempotent"])
        with self.assertRaisesRegex(LabError, "CHANGE_ID_CONFLICT"):
            self.lab.request(HR, "CHG-1001", intent("joiner", department="support", name="Demo New"))
        self.approve("CHG-1001")
        self.assertTrue(self.lab.approve(SEC, "CHG-1001", self.confirmation("CHG-1001"))["idempotent"])
        self.lab.apply(IAM, "CHG-1001", True)
        self.assertEqual(self.lab.apply(IAM, "CHG-1001", True)["status"], "ALREADY_APPLIED")
        self.assertTrue(self.lab.request(HR, "CHG-1001", change)["idempotent"])
        with self.assertRaisesRegex(LabError, "USER_ALREADY_EXISTS"):
            self.request("CHG-1002", change)
        self.assertEqual(sum(e["kind"] == "applied" for e in self.lab.read(AUD, audit=True)["events"]), 1)

    def test_stale_approved_plan_fails_closed(self):
        self.request("CHG-1001", intent("mover", user="demo-001", department="finance"))
        self.approve("CHG-1001")
        self.execute("CHG-1002", intent("mover", user="demo-001", department="support"))
        before = self.lab.read(AUD)
        with self.assertRaisesRegex(LabError, "STALE_PLAN"):
            self.lab.apply(IAM, "CHG-1001", True)
        self.assertEqual(before, self.lab.read(AUD))

    def test_stale_request_cannot_be_approved(self):
        self.request("CHG-1001", intent("mover", user="demo-001", department="finance"))
        self.execute("CHG-1002", intent("leaver", user="demo-001"))
        with self.assertRaisesRegex(LabError, "STALE_PLAN"):
            self.approve("CHG-1001")
        self.assertFalse(self.lab.read(AUD)["demo-001"]["enabled"])

    def test_protected_and_invalid_input(self):
        before = self.lab.read(AUD)
        invalid = [intent("leaver", user="demo-999"), intent("joiner", user="real@example.com", department="operations", name="Demo New"),
                   intent("joiner", department="global-admin", name="Demo New"), intent("joiner", department="support", name="A real name"),
                   intent("mover", user="demo-001", department="operations"), intent("leaver", user="demo-001", department="support")]
        for idx, change in enumerate(invalid, 1):
            with self.assertRaises(LabError):
                self.request("CHG-20%02d" % idx, change)
        self.assertEqual(before, self.lab.read(AUD))

    def test_tamper_and_partial_tail_fail_closed(self):
        self.request("CHG-1001", intent("joiner", department="support", name="Demo New"))
        original = self.path.read_bytes()
        lines = original.splitlines()
        record = json.loads(lines[1])
        record["actor"] = "security-morgan"
        self.path.write_bytes(lines[0] + b"\n" + json.dumps(record).encode() + b"\n")
        with self.assertRaisesRegex(LabError, "JOURNAL_HASH_MISMATCH"):
            self.lab.apply(IAM, "CHG-1001", True)
        self.path.write_bytes(original + b'{')
        with self.assertRaisesRegex(LabError, "INCOMPLETE_JOURNAL"):
            self.lab.read(AUD)

    def test_reinit_does_not_overwrite(self):
        before = self.path.read_bytes()
        with self.assertRaisesRegex(LabError, "ALREADY_INITIALIZED"):
            self.lab.init(IAM)
        self.assertEqual(before, self.path.read_bytes())

if __name__ == "__main__":
    unittest.main()
