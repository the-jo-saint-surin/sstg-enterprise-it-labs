"""Offline request-to-reconciliation IAM simulation; no network or directory writes."""
from __future__ import annotations
import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

class Blocked(Exception):
    pass

def require(condition, explanation):
    if not condition:
        raise Blocked(explanation)

def stamp(value):
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        require(dt.tzinfo is not None, "Timestamp must include UTC offset")
        return dt.astimezone(timezone.utc)
    except (AttributeError, TypeError, ValueError):
        raise Blocked("Invalid timestamp")

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

class Governance:
    """Labels simulate actors; an authenticated identity or connector is not implied."""
    def __init__(self, fixture):
        self.people = deepcopy(fixture["people"])
        self.catalog = deepcopy(fixture["catalog"])
        self.conflicts = [set(pair) for pair in fixture["sod"]]
        self.actors = deepcopy(fixture["actors"])
        self.requests = {}
        self.grants = {}
        self.observed = set()
        self.reviews = {}
        self.plans = {}
        self.audit = []
        self.seen = {}
        self.now = stamp(fixture["start"])
        self.revision = 0

    def role(self, actor, expected):
        require(actor in self.actors[expected], f"Actor must be {expected}")

    def active(self, person, entitlement, now=None):
        record = self.grants.get((person, entitlement))
        return bool(record and stamp(record["expires"]) > (now or self.now))

    def eligible(self, person, entitlement, now=None, ignore_self=False):
        require(person in self.people and self.people[person]["status"] == "ACTIVE", "Identity not eligible")
        require(entitlement in self.catalog, "Unknown entitlement")
        require(self.people[person]["department"] in self.catalog[entitlement]["departments"], "Department not entitled")
        current = {e for p,e in self.grants if p == person and self.active(p,e,now)}
        # The target system must also be checked; unexpected observed access can create a conflict.
        current |= {e for p,e in self.observed if p == person}
        if ignore_self:
            current.discard(entitlement)
        require(not any(pair <= (current | {entitlement}) for pair in self.conflicts), "Separation-of-duties conflict")

    def request(self, event):
        rid, person, entitlement, actor = (event[k] for k in ("request", "person", "entitlement", "actor"))
        require(rid not in self.requests, "Request ID already exists")
        require(actor == person, "Requester must be subject in this fixture")
        self.eligible(person, entitlement)
        require((person,entitlement) not in self.observed and not self.active(person,entitlement), "Existing access must be reconciled, not duplicated")
        expires = stamp(event["expires"])
        require(self.now < expires, "Request already expired")
        require((expires-self.now).total_seconds() <= self.catalog[entitlement]["maximum_hours"]*3600, "Requested duration exceeds policy")
        require(isinstance(event["reason"], str) and len(event["reason"].strip()) >= 12, "Business justification required")
        payload = {k:event[k] for k in ("request","person","entitlement","expires","reason")}
        self.requests[rid] = {"payload":payload,"hash":digest(payload),"approvals":{},"state":"PENDING"}
        return {"request":rid,"request_hash":self.requests[rid]["hash"]}

    def approval(self, event):
        req = self.requests[event["request"]]
        data = req["payload"]
        person, entitlement, actor = data["person"], data["entitlement"], event["actor"]
        stage = event["stage"]
        require(req["state"] in {"PENDING","APPROVED"}, "Request no longer actionable")
        require(stamp(data["expires"]) > self.now, "Request expired")
        require(event["request_hash"] == req["hash"], "Approval is not bound to current request")
        require(stage in {"manager","owner"}, "Unknown approval stage")
        require(stage not in req["approvals"], "Stage already decided")
        require(actor != person, "Subject cannot self-approve")
        expected = self.people[person]["manager"] if stage == "manager" else self.catalog[entitlement]["owner"]
        require(actor == expected, "Incorrect designated approver")
        if stage == "owner":
            require(req["approvals"].get("manager") is not None, "Manager approval must come first")
            require(actor != req["approvals"]["manager"], "Manager and app owner must be distinct")
        require(event["decision"] in {"APPROVE","DENY"}, "Unsupported decision")
        require(isinstance(event["reason"],str) and len(event["reason"].strip()) >= 12, "Decision reason required")
        if event["decision"] == "DENY":
            req["state"] = "DENIED"
        else:
            req["approvals"][stage] = actor
            if set(req["approvals"]) == {"manager","owner"}:
                req["state"] = "APPROVED"
        return {"request":event["request"], "request_hash":req["hash"],"state":req["state"], "stage":stage,"reason":event["reason"]}

    def provision(self, event):
        self.role(event["actor"], "operators")
        req = self.requests[event["request"]]
        data = req["payload"]
        person, entitlement = data["person"],data["entitlement"]
        key = person,entitlement
        require(req["state"] == "APPROVED", "Both approvals required")
        require(event["request_hash"] == req["hash"], "Approved request hash mismatch")
        require(event["actor"] not in {person, *req["approvals"].values()}, "Operator must be independent")
        require(stamp(data["expires"]) > self.now, "Approval expired before provisioning")
        self.eligible(person, entitlement)
        require(key not in self.grants and key not in self.observed, "Existing or residual membership; reconcile first")
        self.grants[key] = {"request":event["request"],"expires":data["expires"]}
        self.observed.add(key)
        req["state"]="PROVISIONED"
        self.revision += 1
        return {"person":person,"entitlement":entitlement,"expires":data["expires"],"verified":key in self.observed}

    def expire(self, event):
        self.role(event["actor"], "expiry_services")
        expired = [key for key,g in self.grants.items() if stamp(g["expires"]) <= self.now]
        for key in expired:
            self.observed.discard(key)
            self.requests[self.grants[key]["request"]]["state"]="EXPIRED"
            del self.grants[key]
        self.revision += bool(expired)
        return {"expired":[list(key) for key in sorted(expired)],"verified_absent":all(key not in self.observed for key in expired)}

    def drift(self, event):
        self.role(event["actor"], "connector_simulators")
        key = event["person"],event["entitlement"]
        if event["kind"] == "drift_add":
            self.observed.add(key)
        else:
            self.observed.discard(key)
        self.revision += 1
        return {"observed":key in self.observed, "person":key[0],"entitlement":key[1]}

    def review(self, event):
        key = event["person"],event["entitlement"]
        require(self.active(*key), "No active grant to review")
        require(event["actor"] == self.catalog[key[1]]["owner"], "Only designated app owner can attest")
        require(event["actor"] != key[0], "No self-attestation")
        require(event["decision"] in {"KEEP","REMOVE","ESCALATE"}, "Invalid review decision")
        require(isinstance(event["reason"],str) and len(event["reason"].strip()) >= 12, "Attestation rationale required")
        require(event["review"] not in self.reviews, "Review ID already used")
        if event["decision"] == "KEEP":
            self.eligible(*key, ignore_self=True)
        review = {k:event[k] for k in ("review","actor","person","entitlement","decision","reason")}
        review["grant_request"] = self.grants[key]["request"]
        self.reviews[event["review"]] = review
        self.revision += 1
        return review

    def desired(self):
        removals = {(r["person"],r["entitlement"]) for r in self.reviews.values()
                    if r["decision"]=="REMOVE" and self.grants.get((r["person"],r["entitlement"]),{}).get("request")==r["grant_request"]}
        wanted = {key for key in self.grants if self.active(*key) and self.people[key[0]]["status"]=="ACTIVE"}
        return wanted-removals, removals

    def reconciliation(self, event):
        self.role(event["actor"], "auditors")
        require(event["plan"] not in self.plans,"Plan ID already used")
        wanted, removals = self.desired()
        additions, revocations, escalations = [], [], []
        for key in sorted((wanted-self.observed)):
            try:
                self.eligible(*key, ignore_self=True)
                additions.append(list(key))
            except Blocked as ex:
                escalations.append({"key":list(key),"reason":str(ex)})
        for key in sorted((self.observed-wanted)|removals):
            if key[0] not in self.people or key[1] not in self.catalog:
                escalations.append({"key":list(key),"reason":"Unknown source identity or entitlement; manual investigation"})
            else:
                revocations.append(list(key))
        for r in self.reviews.values():
            if r["decision"] == "ESCALATE":
                escalations.append({"key":[r["person"],r["entitlement"]],"reason":r["reason"]})
        payload={"plan":event["plan"],"auditor":event["actor"],"revision":self.revision,"add":additions,
                 "remove":revocations,"review_removals":[list(k) for k in sorted(removals)],"escalations":escalations}
        self.plans[event["plan"]]={"payload":payload,"hash":digest(payload),"approved":None,"applied":False}
        return payload | {"plan_hash":digest(payload)}

    def approve_plan(self, event):
        self.role(event["actor"],"security_approvers")
        plan=self.plans[event["plan"]]
        require(not plan["applied"] and plan["approved"] is None, "Plan already decided")
        require(event["actor"] != plan["payload"]["auditor"], "Auditor cannot approve own plan")
        require(event["plan_hash"] == plan["hash"], "Plan hash mismatch")
        require(plan["payload"]["revision"] == self.revision, "Stale snapshot; generate new plan")
        plan["approved"]=event["actor"]
        return {"plan":event["plan"],"plan_hash":plan["hash"]}

    def apply_plan(self, event):
        self.role(event["actor"],"operators")
        p=self.plans[event["plan"]]
        plan=p["payload"]
        require(p["approved"] and not p["applied"], "Independent approval required")
        require(event["actor"] not in {p["approved"],plan["auditor"]}, "Independent operator required")
        require(p["hash"]==event["plan_hash"] and plan["revision"]==self.revision, "Stale plan or wrong hash")
        wanted, removals=self.desired()
        for pair in plan["add"]:
            key=tuple(pair)
            require(key in wanted, "Grant expired or review changed since plan")
            self.eligible(*key,ignore_self=True)
        # Two new simultaneous groups can conflict even if each alone appeared safe.
        projected=(self.observed-{tuple(x) for x in plan["remove"]})|{tuple(x) for x in plan["add"]}
        for person,_ in projected:
            entitlements={e for p,e in projected if p==person}
            require(not any(pair<=entitlements for pair in self.conflicts), "Projected SoD conflict; replan/escalate")
        for pair in plan["remove"]:
            self.observed.discard(tuple(pair))
        for pair in plan["review_removals"]:
            key=tuple(pair)
            grant=self.grants.pop(key,None)
            if grant:
                self.requests[grant["request"]]["state"]="REVOKED"
        for pair in plan["add"]:
            self.observed.add(tuple(pair))
        p["applied"]=True
        self.revision+=1
        wanted,_=self.desired()
        return {"plan":event["plan"],"verified_adds":plan["add"],"verified_removals":plan["remove"],
                "remaining_missing":[list(k) for k in sorted(wanted-self.observed)],
                "remaining_excess":[list(k) for k in sorted(self.observed-wanted)],
                "escalations":plan["escalations"]}

    def event(self, event):
        """Each unique attempt, including denials and duplicate replays, receives evidence."""
        original=deepcopy(event)
        eid=event.get("id")
        fingerprint=digest(original)
        outcome="BLOCKED"
        result={}
        try:
            require(isinstance(eid,str) and bool(eid),"Event ID required")
            if eid in self.seen:
                require(self.seen[eid] == fingerprint,"Reused event ID with differing payload")
                outcome="NOOP"
                result={"reason":"Exact event replay"}
            else:
                self.seen[eid]=fingerprint
                now=stamp(event["at"])
                require(now >= self.now,"Out-of-order clock")
                self.now=now
                work=deepcopy(event)
                handler={"request":self.request,"approval":self.approval,"provision":self.provision,
                         "expire":self.expire,"drift_add":self.drift,"drift_remove":self.drift,
                         "review":self.review,"reconcile":self.reconciliation,
                         "approve_plan":self.approve_plan,"apply_plan":self.apply_plan}
                require(work.get("kind") in handler,"Unsupported event kind")
                result=handler[work["kind"]](work)
                outcome="APPLIED"
        except (Blocked,KeyError,TypeError) as ex:
            result={"reason":str(ex)}
        row={"seq":len(self.audit)+1,"event":original,"outcome":outcome,"result":result,
             "previous_hash":self.audit[-1]["hash"] if self.audit else "GENESIS"}
        row["hash"]=digest(row)
        self.audit.append(row)
        return row

    def report(self):
        wanted,_=self.desired()
        return {"simulation_only":True,"clock":self.now.isoformat(),"revision":self.revision,
                "summary":{s:sum(a["outcome"]==s for a in self.audit) for s in ("APPLIED","BLOCKED","NOOP")},
                "requests":self.requests,"active_grants":[list(k) for k in sorted(wanted)],
                "observed":[list(k) for k in sorted(self.observed)],
                "missing":[list(k) for k in sorted(wanted-self.observed)],
                "excess":[list(k) for k in sorted(self.observed-wanted)],
                "reviews":self.reviews,"plans":self.plans,"audit":self.audit}

def verify_audit(rows):
    head="GENESIS"
    for n,row in enumerate(rows,1):
        candidate={k:v for k,v in row.items() if k!="hash"}
        if row.get("seq")!=n or row.get("previous_hash")!=head or row.get("hash")!=digest(candidate):
            return False
        head=row["hash"]
    return True

def run_fixture(fixture):
    model=Governance(fixture)
    for event in fixture["events"]:
        model.event(event)
    return model.report()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture",type=Path,default=Path(__file__).with_name("scenario.json"))
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    report=run_fixture(json.loads(args.fixture.read_text()))
    require(verify_audit(report["audit"]),"Audit verification failed")
    output=json.dumps(report,indent=2,sort_keys=True)+"\n"
    if args.output:
        with args.output.open("x",encoding="utf-8") as stream: stream.write(output)
    else:
        print(output,end="")
if __name__=="__main__":
    main()
