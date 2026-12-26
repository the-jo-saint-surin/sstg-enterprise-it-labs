"""Synthetic SOC alert triage. Python 3.10+; standard library only."""
import argparse, csv, hashlib, json, sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

RULES = {"failed_then_success", "unfamiliar_context", "disabled_account_attempt"}
DEFAULTS = {
    "enabled_rules": sorted(RULES),
    "failure_threshold": 3, "failure_window_minutes": 15,
    "endpoint_window_minutes": 10, "known_contexts": {}, "disabled_accounts": []
}
RECOMMENDATIONS = {
    "failed_then_success": ["Confirm user activity and authentication method through approved process.",
                            "Review sign-in history and related endpoint events; escalate on corroboration."],
    "unfamiliar_context": ["Check approved travel, VPN, proxy and managed-device changes.",
                           "Validate the baseline and authentication details before disposition."],
    "disabled_account_attempt": ["Confirm account state at event time against authoritative directory/audit records.",
                                 "Check approved service tasks, offboarding and subsequent sign-in activity; escalate if warranted."]
}
def config(raw):
    if not isinstance(raw, dict) or set(raw) - set(DEFAULTS):
        raise ValueError("Config must be an object with recognized keys.")
    c = DEFAULTS | raw
    for key in ("failure_threshold", "failure_window_minutes", "endpoint_window_minutes"):
        if not isinstance(c[key], int) or isinstance(c[key], bool) or c[key] < 1:
            raise ValueError(key + " must be a positive integer.")
    if (not isinstance(c["enabled_rules"], list) or
        any(not isinstance(r, str) or r not in RULES for r in c["enabled_rules"])):
        raise ValueError("Invalid enabled_rules.")
    if not isinstance(c["known_contexts"], dict):
        raise ValueError("known_contexts must be an object.")
    known = {}
    for user, baseline in c["known_contexts"].items():
        if not isinstance(user, str) or not user.strip() or not isinstance(baseline, dict) or set(baseline)-{"locations","devices"}:
            raise ValueError("Invalid user/baseline.")
        normalized = {}
        for field, values in baseline.items():
            if not isinstance(values, list) or any(not isinstance(v,str) or not v.strip() for v in values):
                raise ValueError("Baseline fields must be lists of nonempty strings.")
            normalized[field] = {v.strip().casefold() for v in values}
        known[user.strip().casefold()] = normalized
    if not isinstance(c["disabled_accounts"], list) or any(not isinstance(u,str) or not u.strip() for u in c["disabled_accounts"]):
        raise ValueError("disabled_accounts must be a list of nonempty strings.")
    c["known_contexts"] = known
    c["disabled_accounts"] = {u.strip().casefold() for u in c["disabled_accounts"]}
    return c

def field(row, key, required=False):
    value = row.get(key)
    if value is None or value == "":
        if required:
            raise ValueError("missing " + key)
        return ""
    if not isinstance(value, str):
        raise ValueError("non-string " + key)
    value = value.strip()
    if required and not value:
        raise ValueError("blank " + key)
    return value

def normalize(row):
    if not isinstance(row,dict):
        raise ValueError("row must be an object")
    e = {k:field(row,k,k in ("event_id","source","timestamp","user","outcome"))
         for k in ("event_id","source","timestamp","user","outcome","device","location","ip","account_status")}
    for k in ("source","user","outcome","account_status","device","location"):
        e[k] = e[k].casefold()
    if e["source"] not in {"signin","endpoint"} or e["outcome"] not in {"failure","success"}:
        raise ValueError("unknown source or outcome")
    if e["account_status"] not in {"","active","disabled"}:
        raise ValueError("unknown account_status")
    dt = datetime.fromisoformat(e["timestamp"].replace("Z","+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timestamp requires timezone")
    e["timestamp"] = dt.astimezone(timezone.utc).isoformat()
    e["_dt"] = dt.astimezone(timezone.utc)
    return e

def key(e):
    return e["source"] + ":" + e["event_id"]

def load_rows(path):
    p = Path(path)
    with p.open(encoding="utf-8-sig",newline="") as f:
        if p.suffix.lower() == ".csv":
            return list(csv.DictReader(f))
        if p.suffix.lower() == ".json":
            rows=json.load(f)
            if not isinstance(rows,list):
                raise ValueError(str(p)+": JSON must contain an array.")
            return rows
        raise ValueError("Input must end in .json or .csv.")

def triage(rows, raw_config=None):
    c=config({} if raw_config is None else raw_config)
    bad, unique, conflicts = [], {}, set()
    duplicates=0
    for i,row in enumerate(rows,1):
        try:
            e=normalize(row)
            k=key(e)
            if k in conflicts:
                duplicates+=1
                continue
            if k in unique:
                if unique[k] == e:
                    duplicates+=1
                else:
                    bad.append({"row":i,"reason":"conflicting event ID; all versions excluded: "+k})
                    del unique[k]
                    conflicts.add(k)
                continue
            unique[k]=e
        except (ValueError, TypeError, OverflowError) as exc:
            bad.append({"row":i,"reason":str(exc)})
    events=sorted(unique.values(),key=lambda e:(e["_dt"], key(e)))
    endpoint=defaultdict(list)
    for e in events:
        if e["source"]=="endpoint":
            endpoint[e["user"]].append(e)
    alerts=[]
    enabled=set(c["enabled_rules"])
    ew=timedelta(minutes=c["endpoint_window_minutes"])
    fw=timedelta(minutes=c["failure_window_minutes"])
    def emit(rule, anchor, evidence, reason, severity):
        related=[key(r) for r in endpoint[anchor["user"]]
                 if key(r)!=key(anchor) and abs(r["_dt"]-anchor["_dt"])<=ew]
        aid=hashlib.sha256((rule+"|"+key(anchor)).encode()).hexdigest()[:16]
        alerts.append({"alert_id":aid,"rule":rule,"severity":severity,
                       "status":"needs_review","timestamp":anchor["timestamp"],"user":anchor["user"],
                       "anchor":key(anchor),"evidence":list(dict.fromkeys(key(r) for r in evidence)),
                       "related_endpoint_context":related,"reason":reason,
                       "recommendations":RECOMMENDATIONS[rule]})
    failures=defaultdict(list)
    for e in events:
        user=e["user"]
        if "disabled_account_attempt" in enabled:
            disabled=e["account_status"]=="disabled" or (not e["account_status"] and user in c["disabled_accounts"])
            if disabled:
                basis="event status" if e["account_status"] else "configured snapshot (verify event-time state)"
                emit("disabled_account_attempt",e,[e],"Access attempt involving disabled account; basis: "+basis,
                     "high" if e["outcome"]=="success" else "medium")
        if e["source"]!="signin":
            continue
        recent=[r for r in failures[user] if e["_dt"]-r["_dt"]<=fw]
        if e["outcome"]=="failure":
            failures[user]=recent+[e]
            continue
        previous=[r for r in recent if r["_dt"]<e["_dt"]]
        if "failed_then_success" in enabled and len(previous)>=c["failure_threshold"]:
            emit("failed_then_success",e,previous+[e],
                 f"{len(previous)} unique prior failures in {c['failure_window_minutes']} minutes followed by success.",
                 "high")
        failures[user]=[]
        if "unfamiliar_context" in enabled and user in c["known_contexts"]:
            baseline=c["known_contexts"][user]
            unexpected=[k for k, plural in (("location","locations"),("device","devices"))
                        if e[k] and baseline.get(plural) and e[k] not in baseline[plural]]
            if unexpected:
                emit("unfamiliar_context",e,[e],
                     "Outside supplied known context: "+", ".join(unexpected)+". Not proof of compromise.",
                     "medium")
    alerts.sort(key=lambda a:(a["timestamp"],a["rule"],a["anchor"]))
    return {"input_count":len(rows),"valid_events":len(events),"duplicate_rows":duplicates,
            "excluded_conflicting_ids":sorted(conflicts),"warnings":bad,"alert_count":len(alerts),"alerts":alerts}

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input",nargs="+",required=True,help="Normalized synthetic JSON/CSV log paths")
    ap.add_argument("--config",required=True,help="Detection config JSON")
    ap.add_argument("--output",help="JSON report path (stdout by default)")
    args=ap.parse_args(argv)
    try:
        rows=[row for path in args.input for row in load_rows(path)]
        raw=json.loads(Path(args.config).read_text(encoding="utf-8"))
        output=json.dumps(triage(rows,raw),indent=2,ensure_ascii=False)+"\n"
        if args.output:
            Path(args.output).write_text(output,encoding="utf-8")
        else:
            print(output,end="")
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"Error: {exc}",file=sys.stderr)
        return 2
if __name__=="__main__":
    raise SystemExit(main())
