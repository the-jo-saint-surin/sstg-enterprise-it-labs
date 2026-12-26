import io,json,unittest
from contextlib import redirect_stdout,redirect_stderr
from unittest.mock import patch
from sso_triage import triage,main
T={"ticket_id":"T","user":"u@example.invalid","app":"App","correlation_id":"C",
   "protocol":"SAML","symptom":"No access","affected_count":1}
def log(obs,source="signin",**changes):
    return {"event_id":"L","user":T["user"],"app":"App","correlation_id":"C",
            "source":source,"observation":obs,"detail":"synthetic",**changes}
def result(ls,**kw):return triage([T|kw],ls)["results"][0]
class TroubleshootingTests(unittest.TestCase):
    def test_primary(self):self.assertEqual(result([log("primary_auth_failure")])["category"],"authentication")
    def test_assignment(self):self.assertEqual(result([log("assignment_missing","app_assignment")])["category"],"authorization")
    def test_mfa(self):
        for obs in ("mfa_enrollment_required","mfa_not_completed"):
            self.assertEqual(result([log(obs,"authentication")])["category"],"authentication")
    def test_ca(self):self.assertEqual(result([log("ca_denied","conditional_access")])["category"],"policy")
    def test_federation(self):
        for obs in ("saml_cert_expired","saml_metadata_mismatch"):
            self.assertEqual(result([log(obs,"app_validation")])["category"],"federation")
        self.assertEqual(result([log("oidc_metadata_mismatch","app_validation")],protocol="OIDC")["category"],"federation")
    def test_wrong_protocol_or_source(self):
        self.assertEqual(result([log("saml_cert_expired","app_validation")],protocol="OIDC")["category"],"insufficient_evidence")
        self.assertEqual(result([log("ca_denied","signin")])["category"],"insufficient_evidence")
    def test_provisioning(self):self.assertEqual(result([log("provisioning_failed","provisioning")])["category"],"provisioning")
    def test_incident(self):
        l=log("service_outage_confirmed","service_health");self.assertEqual(result([l],affected_count=8)["category"],"service_outage")
        self.assertEqual(result([l])["category"],"insufficient_evidence")
        r=result([],affected_count=8);self.assertEqual((r["category"],r["priority"]),("insufficient_evidence","high"))
    def test_no_guess_from_successful_signin(self):
        r=result([log("sign_in_succeeded")]);self.assertEqual(r["category"],"insufficient_evidence")
        self.assertEqual(result([log("access_succeeded","app_access")])["category"],"access_verified")
    def test_correlation(self):
        for changes in ({"user":"different"},{"app":"different"},{"correlation_id":"different"}):
            self.assertEqual(result([log("primary_auth_failure",**changes)])["matched_log_count"],0)
    def test_conflict(self):
        self.assertEqual(result([log("assignment_missing","app_assignment"),log("access_succeeded","app_access",event_id="L2")])["category"],"multiple_or_conflicting_signals")
        self.assertEqual(result([log("assignment_missing","app_assignment"),log("ca_denied","conditional_access",event_id="L2")])["category"],"multiple_or_conflicting_signals")
    def test_invalid_dedup(self):
        l=log("primary_auth_failure");r=triage([T],[l,l,{}])
        self.assertEqual(r["results"][0]["matched_log_count"],1);self.assertEqual(len(r["warnings"]),1)
        r=triage([T],[l,log("sign_in_succeeded")])
        self.assertEqual(r["results"][0]["category"],"insufficient_evidence");self.assertTrue(r["warnings"])
        r=triage([T,{},T],[]);self.assertEqual(r["processed"],1);self.assertEqual(len(r["warnings"]),2)
    def test_cli(self):
        mapping={"tickets.json":json.dumps([T]),"logs.json":json.dumps([log("primary_auth_failure")])}
        def read(path,*args,**kwargs):return mapping[path.name]
        with patch("pathlib.Path.read_text",new=read),redirect_stdout(io.StringIO()) as out:
            status=main(["--tickets","tickets.json","--logs","logs.json"])
        self.assertEqual(status,0);self.assertEqual(json.loads(out.getvalue())["results"][0]["category"],"authentication")
        with patch("pathlib.Path.read_text",return_value="{}"),redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--tickets","tickets.json","--logs","logs.json"]),2)
if __name__=="__main__":unittest.main(verbosity=2)
