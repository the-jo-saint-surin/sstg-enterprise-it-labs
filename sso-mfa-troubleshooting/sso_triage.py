"""Offline synthetic IAM/SSO tickets: read-only diagnosis, no identity operations."""
import argparse, json, sys
from pathlib import Path

# (classification, owner, evidence-aligned next action, closure check)
RULES = {
 "primary_auth_failure": ("authentication","Service desk","Verify identity using approved procedure; review failure and approved account-recovery path.","User completes approved sign-in; confirm new successful event."),
 "assignment_missing": ("authorization","App owner/IAM","Compare intended access request to qualifying direct/group app assignment; obtain owner approval for correction.","Authorized entitlement and successful app access verified."),
 "mfa_enrollment_required": ("authentication","IAM/helpdesk","Confirm registration requirement in authentication details; direct verified user to approved enrollment/recovery.","Approved factor enrolled and fresh successful sign-in."),
 "mfa_not_completed": ("authentication","IAM/helpdesk","Review MFA stage and method availability; use verified-user recovery if needed.","Approved MFA completion recorded; app access works."),
 "ca_denied": ("policy","Security/endpoint","Collect policy result and device compliance evidence; review intended policy with owner. Do not weaken it.","Intended policy satisfied and fresh successful sign-in verified."),
 "saml_cert_expired": ("federation","Application/IAM owner","Compare documented certificate validity and trusted metadata; coordinate approved certificate rollover.","Owner verifies correct certificate and successful test with authorized account."),
 "saml_metadata_mismatch": ("federation","Application/IAM owner","Compare approved entity identifier, reply/ACS and metadata configuration on both sides; route change for approval.","Approved metadata matches and fresh SSO works."),
 "oidc_metadata_mismatch": ("federation","Application owner","Compare expected issuer, audience/client ID and registered redirect URI using configuration metadata only.","Owner validates approved configuration and authorized test succeeds."),
 "provisioning_failed": ("provisioning","Provisioning/app owner","Compare desired assignment, provisioning job status and target account; review failure and approved retry.","Target account/group exists, correct role verified, access succeeds."),
 "service_outage_confirmed": ("service_outage","Incident manager","Correlate incident scope with confirmed synthetic service-health record; link parent incident, communicate impact.","Incident owner confirms recovery and representative user validates access.")
}
SIGNALS = {
 ("signin","primary_auth_failure"),("app_assignment","assignment_missing"),
 ("authentication","mfa_enrollment_required"),("authentication","mfa_not_completed"),
 ("conditional_access","ca_denied"),("app_validation","saml_cert_expired"),
 ("app_validation","saml_metadata_mismatch"),("app_validation","oidc_metadata_mismatch"),
 ("provisioning","provisioning_failed"),("service_health","service_outage_confirmed")
}
SOURCES={s for s,_ in SIGNALS}|{"app_access"}
SUCCESS={("app_access","access_succeeded"),("signin","sign_in_succeeded")}
PROTOCOL={"SAML","OIDC"}
REQ_T={"ticket_id","user","app","correlation_id","protocol","symptom","affected_count"}
REQ_L={"event_id","user","app","correlation_id","source","observation","detail"}
def validate(row, required):
    if not isinstance(row,dict) or not required.issubset(row):
        raise ValueError("Missing required fields or non-object")
    for k in required-{"affected_count"}:
        if not isinstance(row[k],str) or not row[k].strip():
            raise ValueError("Invalid "+k)
    if "affected_count" in required and (type(row["affected_count"]) is not int or row["affected_count"]<1):
        raise ValueError("affected_count must be positive integer")
def triage(tickets, logs):
    if not isinstance(tickets,list) or not isinstance(logs,list):
        raise ValueError("Input files must contain JSON arrays")
    warnings=[]; events={}; rejected=set()
    for i,row in enumerate(logs,1):
        try:
            validate(row,REQ_L)
            if row["source"] not in SOURCES: raise ValueError("Unknown source")
            eid=row["event_id"]
            if eid in rejected: continue
            if eid in events and events[eid]!=row:
                rejected.add(eid);del events[eid];raise ValueError("Conflicting event ID; all versions excluded")
            events[eid]=row
        except ValueError as exc:
            warnings.append({"log_row":i,"reason":str(exc)})
    results=[]; seen=set()
    for i,t in enumerate(tickets,1):
        try:
            validate(t,REQ_T)
            if t["protocol"] not in PROTOCOL: raise ValueError("Unknown protocol")
            if t["ticket_id"] in seen: raise ValueError("Duplicate ticket ID")
            seen.add(t["ticket_id"])
        except ValueError as exc:
            warnings.append({"ticket_row":i,"reason":str(exc)});continue
        matching=sorted([r for r in events.values() if all(r[k]==t[k] for k in ("user","app","correlation_id"))],key=lambda r:r["event_id"])
        eligible=[]; success=[]
        for r in matching:
            obs=r["observation"]; signal=(r["source"],obs)
            if signal in SUCCESS: success.append(r)
            if signal not in SIGNALS: continue
            if obs.startswith("saml_") and t["protocol"]!="SAML": continue
            if obs.startswith("oidc_") and t["protocol"]!="OIDC": continue
            if obs=="service_outage_confirmed" and t["affected_count"]<2: continue
            eligible.append(r)
        finding_ids=sorted(set(r["observation"] for r in eligible))
        app_ok=any(r["source"]=="app_access" for r in success)
        if len(finding_ids)>1 or (finding_ids and app_ok):
            category,owner,next_step,closure="multiple_or_conflicting_signals","IAM lead","Reconcile correlated evidence and event chronology; do not guess or change access.","One verified blocker or recovery established; document remaining risk."
            evidence=eligible+success
        elif finding_ids:
            category,owner,next_step,closure=RULES[finding_ids[0]];evidence=eligible
        elif app_ok:
            category,owner,next_step,closure="access_verified","Service desk","Confirm user can reach intended resource; record successful test.","User confirms restored access and support ticket records result."
            evidence=[r for r in success if r["source"]=="app_access"]
        else:
            category,owner,next_step,closure="insufficient_evidence","Service desk","Collect a fresh correlation ID/time, affected scope, and relevant read-only logs. Investigate service scope if multiple users.","Evidence identifies a verified blocker or restored access."
            evidence=[]
        priority="high" if t["affected_count"]>=5 or category=="service_outage" else "normal"
        results.append({"ticket_id":t["ticket_id"],"category":category,"priority":priority,
                        "findings":finding_ids,"owner":owner,"evidence":sorted({r["event_id"] for r in evidence}),
                        "matched_log_count":len(matching),"next_step":next_step,"closure":closure})
    return {"ticket_count":len(tickets),"processed":len(results),"warnings":warnings,"results":results}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tickets",required=True);p.add_argument("--logs",required=True);p.add_argument("--output")
    args=p.parse_args(argv)
    try:
        ts=json.loads(Path(args.tickets).read_text(encoding="utf-8"))
        ls=json.loads(Path(args.logs).read_text(encoding="utf-8"))
        report=json.dumps(triage(ts,ls),indent=2)+"\n"
        if args.output: Path(args.output).write_text(report,encoding="utf-8")
        else: print(report,end="")
        return 0
    except (ValueError,OSError,TypeError) as exc:
        print(f"Error: {exc}",file=sys.stderr);return 2
if __name__=="__main__": raise SystemExit(main())
