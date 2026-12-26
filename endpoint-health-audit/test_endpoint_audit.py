import contextlib, copy, io, json, unittest
from unittest.mock import patch
import endpoint_audit as ea
NOW="2026-12-26T12:00:00Z"
def bundle():
    return {"policy":{"policy_id":"TEST","min_os":{"windows":"10.0.22631","macos":"14.9"},"require_encryption":True,"require_enrollment":True,"max_checkin_hours":48,"allowed_patch_statuses":["current"]},"devices":[{"id":"a","platform":"windows","os_version":"10.0.26100","encrypted":True,"enrolled":True,"last_checkin":"2026-12-24T12:00:00Z","patch_status":"current"}]}
class AuditTests(unittest.TestCase):
    def case(self,**changes):
        b=bundle();b["devices"][0].update(changes)
        return ea.audit(b,NOW)["devices"][0]
    def check(self,row,name):
        return next(c for c in row["checks"] if c["check"]==name)
    def cli(self,raw,*args):
        output,errors=io.StringIO(),io.StringIO()
        with patch("sys.stdin",io.StringIO(raw)),contextlib.redirect_stdout(output),contextlib.redirect_stderr(errors):
            code=ea.main(["--as-of",NOW,*args])
        return code,output.getvalue(),errors.getvalue()
    def test_pass_inclusive_checkin_boundary(self):
        self.assertEqual(self.case()["status"],"COMPLIANT");self.assertEqual(self.check(self.case(),"last_checkin")["status"],"PASS")
    def test_negative_enrollment_encryption_and_patch(self):
        row=self.case(encrypted=False,enrolled=False,patch_status="overdue")
        self.assertEqual(row["status"],"NONCOMPLIANT")
        for key in ("encrypted","enrolled","patch_status"):
            self.assertEqual(self.check(row,key)["status"],"FAIL");self.assertTrue(self.check(row,key)["recommendation"])
    def test_missing_and_wrong_type_are_unknown(self):
        row=self.case(encrypted="true",enrolled=None,os_version=None,patch_status=None)
        self.assertEqual(row["status"],"UNKNOWN")
        for key in ("encrypted","enrolled","os_version","patch_status"):self.assertEqual(self.check(row,key)["status"],"UNKNOWN")
    def test_stale_just_past_boundary(self):
        row=self.case(last_checkin="2026-12-24T11:59:59Z")
        self.assertEqual(self.check(row,"last_checkin")["status"],"FAIL");self.assertEqual(row["status"],"NONCOMPLIANT")
    def test_future_and_naive_checkin_unknown(self):
        for date in ("2026-12-27T12:00:00Z","2026-12-26T11:00:00","nonsense"):
            self.assertEqual(self.check(self.case(last_checkin=date),"last_checkin")["status"],"UNKNOWN")
    def test_numeric_os_comparison_and_invalid_version(self):
        self.assertEqual(self.case(platform="macos",os_version="14.10")["status"],"COMPLIANT")
        self.assertEqual(self.case(platform="macos",os_version="14.8")["status"],"NONCOMPLIANT")
        self.assertEqual(self.case(platform="macos",os_version="14.x")["status"],"UNKNOWN")
    def test_fail_overrides_unknown_but_preserves_it(self):
        row=self.case(encrypted=False,patch_status=None);self.assertEqual(row["status"],"NONCOMPLIANT")
        self.assertEqual(self.check(row,"patch_status")["status"],"UNKNOWN")
    def test_unknown_platform(self):self.assertEqual(self.case(platform="linux")["status"],"UNKNOWN")
    def test_deterministic_input_order(self):
        b=bundle();b["devices"].append(dict(b["devices"][0],id="b",encrypted=False))
        before=ea.audit(b,NOW);b["devices"].reverse();self.assertEqual(ea.audit(b,NOW),before)
    def test_invalid_policy_duplicate_and_empty_inventory(self):
        variants=[bundle(),bundle(),bundle()]
        variants[0]["policy"]["max_checkin_hours"]=True
        variants[1]["devices"].append(copy.deepcopy(variants[1]["devices"][0]));variants[2]["devices"]=[]
        for b in variants:
            with self.assertRaises(ValueError):ea.audit(b,NOW)
    def test_editable_policy(self):
        b=bundle();b["devices"][0]["encrypted"]=False;b["policy"]["require_encryption"]=False
        b["policy"]["allowed_patch_statuses"]=["current","pending"];b["devices"][0]["patch_status"]="pending"
        row=ea.audit(b,NOW)["devices"][0];self.assertEqual(row["status"],"COMPLIANT");self.assertEqual(self.check(row,"encrypted")["status"],"NOT_APPLICABLE")
    def test_cli_json_text_and_exit_codes(self):
        b=bundle();code,out,err=self.cli(json.dumps(b),"--format","json")
        self.assertEqual((code,err),(0,""));self.assertEqual(json.loads(out)["summary"]["COMPLIANT"],1)
        b["devices"][0]["encrypted"]=False;code,out,err=self.cli(json.dumps(b));self.assertEqual((code,err),(1,""));self.assertIn("NONCOMPLIANT",out)
        code,out,err=self.cli("{bad JSON");self.assertEqual((code,out),(2,""));self.assertIn("Input error",err)
        code,out,err=self.cli('{"bad":1e9999}');self.assertEqual(code,2)
if __name__=="__main__":unittest.main()
