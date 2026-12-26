#!/usr/bin/env python3
"""Read-only synthetic endpoint health audit. Python standard library."""
import argparse
import json
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

STATUSES = ("COMPLIANT", "NONCOMPLIANT", "UNKNOWN")
PATCH_VALUES = {"current", "pending", "overdue"}
def version(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,3}",value):
        raise ValueError("expected 1-4 numeric OS version components")
    parts=tuple(int(p) for p in value.split("."))
    return parts+(0,)*(4-len(parts))
def timestamp(value):
    if not isinstance(value,str) or "T" not in value:
        raise ValueError("expected a timezone-aware ISO 8601 timestamp")
    parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:raise ValueError("timestamp requires timezone")
    return parsed.astimezone(timezone.utc)
def validate(bundle):
    if not isinstance(bundle,dict):raise ValueError("input must be an object with policy and devices")
    p,ds=bundle.get("policy"),bundle.get("devices")
    required={"policy_id","min_os","require_encryption","require_enrollment","max_checkin_hours","allowed_patch_statuses"}
    if not isinstance(p,dict) or set(p)!=required:raise ValueError("invalid policy fields")
    if not isinstance(p["policy_id"],str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}",p["policy_id"]):raise ValueError("invalid policy id")
    if not isinstance(p["min_os"],dict) or not p["min_os"] or set(p["min_os"])-{"windows","macos"}:raise ValueError("invalid platform policy")
    for v in p["min_os"].values():version(v)
    if any(type(p[k]) is not bool for k in ("require_encryption","require_enrollment")):raise ValueError("requirements must be booleans")
    h=p["max_checkin_hours"]
    if type(h) not in (int,float) or not math.isfinite(h) or not 0<h<=8760:raise ValueError("invalid check-in hours")
    ps=p["allowed_patch_statuses"]
    if not isinstance(ps,list) or not ps or any(not isinstance(v,str) or v not in PATCH_VALUES for v in ps):raise ValueError("invalid patch status policy")
    if not isinstance(ds,list) or not ds:raise ValueError("empty or malformed inventory cannot establish health")
    seen=set()
    for d in ds:
        if not isinstance(d,dict) or not isinstance(d.get("id"),str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}",d["id"]):raise ValueError("device requires opaque safe identifier")
        if d["id"] in seen:raise ValueError("duplicate device id")
        seen.add(d["id"])
    return p,ds
def finding(check,status,observed,expected,recommendation=""):
    return dict(check=check,status=status,observed=observed,expected=expected,recommendation=recommendation)
def boolean_check(d,key,required,remediation):
    observed=d.get(key)
    if not required:return finding(key,"NOT_APPLICABLE",observed,"not required")
    if type(observed) is not bool:return finding(key,"UNKNOWN",observed,True,"Collect authoritative evidence.")
    return finding(key,"PASS" if observed else "FAIL",observed,True,"" if observed else remediation)
def audit_device(d,p,now):
    platform=d.get("platform")
    checks=[boolean_check(d,"encrypted",p["require_encryption"],"Verify disk encryption and recovery readiness; use approved change control."),
        boolean_check(d,"enrolled",p["require_enrollment"],"Verify device ownership and management assignment; repair enrollment through approved process.")]
    minimum=p["min_os"].get(platform) if isinstance(platform,str) else None
    observed=d.get("os_version")
    if minimum is None:checks.append(finding("os_version","UNKNOWN",observed,"configured platform minimum","Identify platform and obtain approved baseline."))
    else:
        try:ok=version(observed)>=version(minimum)
        except ValueError:checks.append(finding("os_version","UNKNOWN",observed,minimum,"Refresh version inventory."))
        else:checks.append(finding("os_version","PASS" if ok else "FAIL",observed,minimum,"" if ok else "Review approved upgrade path and maintenance window."))
    last=d.get("last_checkin"); max_hours=p["max_checkin_hours"]
    try:
        age=(now-timestamp(last)).total_seconds()/3600
        if age<0:raise ValueError("future check-in")
    except (ValueError,OverflowError):checks.append(finding("last_checkin","UNKNOWN",last,f"0-{max_hours} hours old","Verify timestamp/time zone; refresh inventory before asserting compliance."))
    else:checks.append(finding("last_checkin","PASS" if age<=max_hours else "FAIL",{"timestamp":last,"age_hours":round(age,2)},f"0-{max_hours} hours old","" if age<=max_hours else "Check connectivity and management health; request a sync."))
    patch=d.get("patch_status"); allowed=sorted(set(p["allowed_patch_statuses"]))
    if not isinstance(patch,str) or patch not in PATCH_VALUES:checks.append(finding("patch_status","UNKNOWN",patch,allowed,"Obtain verified update assessment; do not infer patch status from OS alone."))
    else:
        ok=patch in allowed
        checks.append(finding("patch_status","PASS" if ok else "FAIL",patch,allowed,"" if ok else "Verify required updates and schedule approved patching/reboot."))
    statuses={c["status"] for c in checks}
    overall="NONCOMPLIANT" if "FAIL" in statuses else "UNKNOWN" if "UNKNOWN" in statuses else "COMPLIANT"
    return {"id":d["id"],"platform":platform if isinstance(platform,str) and platform in ("windows","macos") else None,"status":overall,"checks":checks}
def audit(bundle,as_of):
    p,ds=validate(bundle);now=timestamp(as_of)
    rows=[audit_device(d,p,now) for d in sorted(ds,key=lambda d:d["id"])]
    counts={s:sum(row["status"]==s for row in rows) for s in STATUSES}
    return {"policy_id":p["policy_id"],"as_of":now.isoformat(),"summary":{"total":len(rows),**counts},"devices":rows}
def render(report):
    s=report["summary"]
    lines=[f"Endpoint audit | {report['policy_id']} | {report['as_of']}",
           f"Total {s['total']} | compliant {s['COMPLIANT']} | noncompliant {s['NONCOMPLIANT']} | unknown {s['UNKNOWN']}"]
    for row in report["devices"]:
        lines.append(f"\n{row['id']} ({row['platform'] or 'unidentified'}): {row['status']}")
        for c in row["checks"]:
            observed=json.dumps(c["observed"],sort_keys=True,ensure_ascii=True);expected=json.dumps(c["expected"],sort_keys=True,ensure_ascii=True)
            lines.append(f"  {c['status']:14} {c['check']}: {observed} | expected {expected}")
            if c["recommendation"]:lines.append("    -> "+c["recommendation"])
    return "\n".join(lines)
def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input",default="-");parser.add_argument("--as-of",required=True);parser.add_argument("--format",choices=("text","json"),default="text")
    args=parser.parse_args(argv)
    try:
        raw=sys.stdin.read() if args.input=="-" else Path(args.input).read_text(encoding="utf-8")
        def bad_constant(value):raise ValueError("invalid JSON constant: "+value)
        def finite_float(value):
            result=float(value)
            if not math.isfinite(result):raise ValueError("non-finite number")
            return result
        report=audit(json.loads(raw,parse_constant=bad_constant,parse_float=finite_float),args.as_of)
    except (OSError,ValueError,OverflowError) as exc:
        print(f"Input error: {exc}",file=sys.stderr);return 2
    print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False) if args.format=="json" else render(report))
    return int(report["summary"]["NONCOMPLIANT"]>0 or report["summary"]["UNKNOWN"]>0)
if __name__=="__main__":raise SystemExit(main())
