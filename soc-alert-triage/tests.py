import io, json, unittest
from contextlib import redirect_stdout
from unittest.mock import patch
from soc_triage import triage, load_rows, main
C={"failure_threshold":3,"failure_window_minutes":15,
   "endpoint_window_minutes":10,"known_contexts":{"ava@example.invalid":{"locations":["boston"],"devices":["lab01"]}},
   "disabled_accounts":["old@example.invalid"]}
def event(i, minute, outcome="failure", user="ava@example.invalid", source="signin", **kw):
    return {"event_id":str(i),"timestamp":f"2027-01-02T08:{minute:02d}:00Z","source":source,
            "user":user,"outcome":outcome,"device":"lab01","location":"boston",**kw}
def rules(report):
    return [a["rule"] for a in report["alerts"]]
class DetectionTests(unittest.TestCase):
    def test_positive_chaindetect_and_correlate(self):
        es=[event(1,0),event(2,1),event(3,2),event(4,3,"success"),event(5,4,"success",source="endpoint")]
        r=triage(list(reversed(es)),C); self.assertEqual(rules(r),["failed_then_success"])
        self.assertEqual(r["alerts"][0]["related_endpoint_context"],["endpoint:5"])
        self.assertEqual(r["alerts"][0]["evidence"],["signin:1","signin:2","signin:3","signin:4"])
    def test_threshold_negative_and_duplicate(self):
        e=event(1,0);r=triage([e,e,event(2,1),event(4,3,"success")],C)
        self.assertEqual(r["duplicate_rows"],1);self.assertEqual(r["alerts"],[])
    def test_window_inclusive(self):
        self.assertIn("failed_then_success",rules(triage([event(1,0),event(2,1),event(3,2),event(4,15,"success")],C)))
        self.assertNotIn("failed_then_success",rules(triage([event(1,0),event(2,1),event(3,2),event(4,16,"success")],C)))
    def test_user_isolation(self):
        es=[event(1,0),event(2,1),event(3,2,user="other@example.invalid"),event(4,3,"success")]
        self.assertEqual(triage(es,C)["alerts"],[])
    def test_success_resets_and_id_stable(self):
        es=[event(1,0),event(2,1),event(3,2),event(4,3,"success"),event(5,4,"success")]
        a=triage(es,C)["alerts"]; self.assertEqual(len(a),1)
        self.assertEqual(a[0]["alert_id"],triage(list(reversed(es)),C)["alerts"][0]["alert_id"])
    def test_unfamiliar_only_explicit_known(self):
        es=[event(1,0,"success",location="new city"),event(2,1,"success",device="newdevice"),
            event(3,2,"success",user="other@example.invalid",location="unknown"),event(4,3,"success",device="",location="")]
        self.assertEqual(rules(triage(es,C)),["unfamiliar_context","unfamiliar_context"])
    def test_disabled_status_snapshot_and_active_conflict(self):
        es=[event(1,0,user="old@example.invalid"),event(2,1,user="old@example.invalid",account_status="active"),
            event(3,2,"success",user="explicit@example.invalid",source="endpoint",account_status="disabled")]
        alerts=triage(es,C)["alerts"]
        self.assertEqual([a["anchor"] for a in alerts],["signin:1","endpoint:3"])
        self.assertEqual([a["severity"] for a in alerts],["medium","high"])
    def test_missing_and_bad_timestamp(self):
        bad=event(3,1);del bad["user"]
        out=triage([{},bad,event(4,3,timestamp="2027-01-02T08:03:00"),event(5,4,"success")],C)
        self.assertEqual(out["valid_events"],1);self.assertEqual(len(out["warnings"]),3)
    def test_conflicting_id_excluded(self):
        es=[event(1,0),event(1,0,"success"),event(2,1),event(3,2),event(4,3,"success")]
        r=triage(es,C); self.assertEqual(r["excluded_conflicting_ids"],["signin:1"])
        self.assertEqual(r["alerts"],[])
    def test_simultaneous_fails_not_prior(self):
        es=[event(1,0),event(2,0),event(3,0),event(4,0,"success")]
        self.assertEqual(triage(es,C)["alerts"],[])
    def test_config(self):
        with self.assertRaises(ValueError):triage([],{"failure_threshold":0})
        with self.assertRaises(ValueError):triage([],{"known_contexts":{"u":{"devices":"x"}}})
        self.assertEqual(triage([event(1,0,"success",location="unknown")],C|{"enabled_rules":[]})["alerts"],[])
    def test_json_csv_and_cli_entry(self):
        events=[event(1,0),event(2,1),event(3,2),event(4,3,"success")]
        json_text=json.dumps(events); csv_text="event_id,timestamp,user,source,outcome\n5,2027-01-02T08:04:00Z,ava@example.invalid,endpoint,success\n"
        def opener(path,*a,**k):
            return io.StringIO({"a.json":json_text,"b.csv":csv_text,"rules.json":json.dumps(C)}[path.name])
        with patch("pathlib.Path.open",new=opener):
            self.assertEqual(len(load_rows("a.json")),4)
            self.assertEqual(len(load_rows("b.csv")),1)
            output=io.StringIO()
            with redirect_stdout(output):
                result=main(["--input","a.json","b.csv","--config","rules.json"])
            self.assertEqual(result,0);report=json.loads(output.getvalue())
            self.assertEqual(report["valid_events"],5);self.assertEqual(report["alert_count"],1)
            self.assertEqual(report["alerts"][0]["related_endpoint_context"],["endpoint:5"])
if __name__=="__main__":unittest.main(verbosity=2)
