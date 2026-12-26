import json
from pathlib import Path
f=Path('fixtures');f.mkdir(exist_ok=True)
C={"failure_threshold":3,"failure_window_minutes":15,"endpoint_window_minutes":10,"enabled_rules":["failed_then_success","unfamiliar_context","disabled_account_attempt"],"known_contexts":{"ava@example.invalid":{"locations":["Boston"],"devices":["LAB01"]},"ben@example.invalid":{"locations":["Boston"],"devices":["LAB02"]}},"disabled_accounts":["old@example.invalid"]}
Path('rules.json').write_text(json.dumps(C,indent=2)+'\n')
def e(id,t,user,outcome,location,device,ip,account_status=""):
    return {"event_id":id,"source":"signin","timestamp":f"2027-01-02T08:{t}:00Z","user":user,"outcome":outcome,"location":location,"device":device,"ip":ip,"account_status":account_status}
es=[e("S01","00","ava@example.invalid","failure","Boston","LAB01","192.0.2.10"),e("S02","01","ava@example.invalid","failure","Boston","LAB01","192.0.2.10"),e("S03","02","ava@example.invalid","failure","Boston","LAB01","192.0.2.10"),e("S04","03","ava@example.invalid","success","Boston","LAB01","192.0.2.10"),e("S05","06","ben@example.invalid","success","Synthetic remote","LAB02","198.51.100.20"),e("S06","07","unknown@example.invalid","success","Unknown","LAB05","203.0.113.30"),e("S07","08","old@example.invalid","failure","Boston","LAB03","192.0.2.15"),e("S02","01","ava@example.invalid","failure","Boston","LAB01","192.0.2.10"),{"event_id":"BAD01","source":"signin","timestamp":"2027-01-02T08:09:00Z","outcome":"failure"}]
(f/'signins.json').write_text(json.dumps(es,indent=2)+'\n')
(f/'endpoint.csv').write_text('event_id,source,timestamp,user,outcome,location,device,ip,account_status\nE01,endpoint,2027-01-02T08:05:00Z,ava@example.invalid,success,Boston,LAB01,192.0.2.10,active\nE02,endpoint,2027-01-02T08:10:00Z,former@example.invalid,success,Boston,LAB04,192.0.2.22,disabled\n')
