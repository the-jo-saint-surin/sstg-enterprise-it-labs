import unittest, json, tempfile, subprocess, sys
from copy import deepcopy
from pathlib import Path
from entitlement_governance import Governance, run_fixture, verify_audit, digest
ROOT=Path(__file__).parent
FIXTURE=json.loads((ROOT/"scenario.json").read_text())
class GovernanceTest(unittest.TestCase):
    def setup_prefix(self,n):
        g=Governance(FIXTURE)
        for e in FIXTURE["events"][:n]:
            g.event(e)
        return g
    def event(self,g,kind,actor,**data):
        e={"id":f"T-{len(g.audit)+1}","at":g.now.isoformat(),"kind":kind,"actor":actor,**data}
        return g.event(e)
    def test_full_fixture_matches(self):
        self.assertEqual(run_fixture(FIXTURE),json.loads((ROOT/"expected_report.json").read_text()))
    def test_final_state(self):
        r=run_fixture(FIXTURE)
        self.assertEqual(r["summary"],{"APPLIED":23,"BLOCKED":7,"NOOP":1})
        self.assertEqual(r["requests"]["REQ-701"]["state"],"EXPIRED")
        self.assertEqual(r["requests"]["REQ-704"]["state"],"REVOKED")
        self.assertEqual(r["missing"],[])
        self.assertEqual(r["excess"],[["retired-identity","HELPDESK_L2"]])
    def test_out_of_order_owner_approval(self):
        g=self.setup_prefix(2)
        self.assertIn("Manager approval must come first",g.audit[-1]["result"]["reason"])
        self.assertFalse(g.observed)
    def test_self_approval(self):
        g=self.setup_prefix(3)
        self.assertIn("self-approve",g.audit[-1]["result"]["reason"])
    def test_one_approval_insufficient(self):
        g=self.setup_prefix(5)
        self.assertIn("Both approvals",g.audit[-1]["result"]["reason"])
        self.assertFalse(g.grants)
    def test_modified_hash_rejected(self):
        g=self.setup_prefix(6)
        self.assertIn("current request",g.audit[-1]["result"]["reason"])
    def test_distinct_owner_manager(self):
        g=self.setup_prefix(4)
        g.catalog["FIN_REQUEST"]["owner"]="manager-finance"
        r=self.event(g,"approval","manager-finance",request="REQ-701",stage="owner",request_hash=g.requests["REQ-701"]["hash"],decision="APPROVE",reason="A detailed approval reason")
        self.assertIn("must be distinct",r["result"]["reason"])
    def test_grant_and_replay(self):
        g=self.setup_prefix(9)
        self.assertEqual(g.audit[-1]["outcome"],"NOOP")
        self.assertEqual(len(g.grants),1)
        event=deepcopy(FIXTURE["events"][7]);event["actor"]="different-operator"
        row=g.event(event)
        self.assertIn("differing payload",row["result"]["reason"])
        self.assertEqual(len(g.grants),1)
    def test_sod_block(self):
        g=self.setup_prefix(10)
        self.assertIn("Separation-of-duties",g.audit[-1]["result"]["reason"])
    def test_inactive_subject(self):
        g=self.setup_prefix(11)
        self.assertIn("not eligible",g.audit[-1]["result"]["reason"])
    def test_privilege_duration(self):
        g=Governance(FIXTURE)
        row=self.event(g,"request","demo-701",request="TOO-LONG",person="demo-701",entitlement="FIN_APPROVE",expires="2026-12-10T08:00:00Z",reason="Business need clearly supplied")
        self.assertIn("duration exceeds policy",row["result"]["reason"])
    def test_denial_stops_request(self):
        g=self.setup_prefix(1)
        data=dict(request="REQ-701",stage="manager",request_hash=g.requests["REQ-701"]["hash"],decision="DENY",reason="Business purpose no longer valid")
        self.assertEqual(self.event(g,"approval","manager-finance",**data)["outcome"],"APPLIED")
        self.assertEqual(g.requests["REQ-701"]["state"],"DENIED")
        self.assertEqual(self.event(g,"provision","operator-iam",request="REQ-701",request_hash=data["request_hash"])["outcome"],"BLOCKED")
        self.assertFalse(g.observed)
    def test_independent_operator(self):
        g=self.setup_prefix(7)
        g.actors["operators"].append("manager-finance")
        row=self.event(g,"provision","manager-finance",request="REQ-701",request_hash=g.requests["REQ-701"]["hash"])
        self.assertIn("independent",row["result"]["reason"])
        self.assertFalse(g.observed)
    def test_sod_rechecked_at_execution(self):
        g=self.setup_prefix(7)
        self.event(g,"drift_add","connector-fixture",person="demo-701",entitlement="FIN_APPROVE")
        row=self.event(g,"provision","operator-iam",request="REQ-701",request_hash=g.requests["REQ-701"]["hash"])
        self.assertIn("Separation-of-duties",row["result"]["reason"])
        self.assertFalse(g.grants)
    def test_expired_request_cannot_provision(self):
        g=self.setup_prefix(7)
        self.event(g,"expire","service-expiry",at="2026-12-01T17:00:00Z")
        row=self.event(g,"provision","operator-iam",request="REQ-701",request_hash=g.requests["REQ-701"]["hash"])
        self.assertIn("expired",row["result"]["reason"])
    def test_stale_reconciliation_no_write(self):
        g=self.setup_prefix(21)
        before=deepcopy(g.observed)
        g.event(FIXTURE["events"][21])
        self.assertIn("Stale plan",g.audit[-1]["result"]["reason"])
        self.assertEqual(g.observed,before)
    def test_plan_requires_approval(self):
        g=self.setup_prefix(19)
        row=self.event(g,"apply_plan","operator-iam",plan="PLAN-01",plan_hash=g.plans["PLAN-01"]["hash"])
        self.assertIn("approval required",row["result"]["reason"])
    def test_unknown_record_escalated_not_deleted(self):
        g=self.setup_prefix(25)
        r=g.audit[-1]["result"]
        self.assertEqual(r["remaining_excess"],[["retired-identity","HELPDESK_L2"]])
        self.assertTrue(any(x["key"]==["retired-identity","HELPDESK_L2"] for x in r["escalations"]))
        self.assertIn(("demo-702","HELPDESK_L2"),g.observed)
    def test_wrong_owner_cannot_review(self):
        g=self.setup_prefix(25)
        r=self.event(g,"review","owner-payments",review="BAD",person="demo-702",entitlement="HELPDESK_L2",decision="REMOVE",reason="Business reason supplied")
        self.assertIn("designated app owner",r["result"]["reason"])
    def test_review_revokes_and_does_not_restore(self):
        g=self.setup_prefix(29)
        self.assertNotIn(("demo-702","HELPDESK_L2"),g.grants)
        self.assertNotIn(("demo-702","HELPDESK_L2"),g.observed)
        self.assertNotIn(("demo-702","HELPDESK_L2"),g.desired()[0])
    def test_expiry_is_verified(self):
        g=self.setup_prefix(30)
        self.assertEqual(g.audit[-1]["result"]["expired"],[["demo-701","FIN_REQUEST"]])
        self.assertTrue(g.audit[-1]["result"]["verified_absent"])
    def test_audit_tampering_detected(self):
        rows=run_fixture(FIXTURE)["audit"]
        self.assertTrue(verify_audit(rows))
        altered=deepcopy(rows);altered[4]["result"]["reason"]="approved anyway"
        self.assertFalse(verify_audit(altered))
        self.assertFalse(verify_audit(rows[1:]))
    def test_cli_entrypoint_no_overwrite(self):
        cmd=[sys.executable,"-B",str(ROOT/"entitlement_governance.py")]
        result=subprocess.run(cmd,capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(result.stdout),run_fixture(FIXTURE))
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"output.json"
            subprocess.run([*cmd,"--output",str(p)],capture_output=True,check=True)
            previous=p.read_bytes()
            rejected=subprocess.run([*cmd,"--output",str(p)],capture_output=True)
            self.assertNotEqual(rejected.returncode,0)
            self.assertEqual(p.read_bytes(),previous)
if __name__=="__main__": unittest.main()
