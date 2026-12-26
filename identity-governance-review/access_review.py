#!/usr/bin/env python3
"""Synthetic access-review campaign, reviewer attestation, and approved plan. No live writes."""
from __future__ import annotations
import argparse
from collections import Counter
from copy import deepcopy
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

FIXTURE = Path(__file__).parent / "fixtures" / "campaign.json"
DEPARTMENTS = {"operations", "support", "finance"}
OWNERS = {"reviewer-ops", "reviewer-support", "reviewer-finance"}
FALLBACK = "reviewer-governance"
APPROVER = "approver-security"
CHOICES = {"KEEP", "REMOVE", "ESCALATE"}
ESCALATE_ONLY = {"ORPHANED_SUBJECT", "OWNER_UNKNOWN", "USAGE_UNKNOWN", "INHERITED_ACCESS", "PRIVILEGED_ENTITLEMENT"}
NO_KEEP = {"INACTIVE_SUBJECT", "OVERPRIVILEGED"}

class ReviewError(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise ReviewError(reason)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def load(path):
    # Reject duplicate JSON keys as well as duplicate domain IDs.
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            require(k not in obj, "DUPLICATE_JSON_KEY")
            obj[k] = v
        return obj
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ReviewError("INVALID_JSON") from exc


def fields(obj, expected, kind):
    require(isinstance(obj, dict) and set(obj) == set(expected), f"INVALID_{kind}_FIELDS")


def matches(value, pattern):
    return isinstance(value, str) and bool(re.fullmatch(pattern, value))


def index(items, kind, shape, id_pattern):
    require(isinstance(items, list) and items, f"INVALID_{kind}_LIST")
    out = {}
    for obj in items:
        fields(obj, shape, kind)
        key = obj["id"]
        require(matches(key, id_pattern), f"INVALID_{kind}_ID")
        require(key not in out, f"DUPLICATE_{kind}_ID")
        out[key] = obj
    return out


def exact_date(value):
    require(matches(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}"), "INVALID_DATE")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ReviewError("INVALID_DATE") from exc


def validate(snapshot):
    fields(snapshot, ("review_id", "as_of", "stale_days", "users", "entitlements", "assignments", "sod_pairs"), "CAMPAIGN")
    require(matches(snapshot["review_id"], r"REV-[0-9]{4}-Q[1-4]"), "INVALID_REVIEW_ID")
    as_of = exact_date(snapshot["as_of"])
    require(type(snapshot["stale_days"]) is int and 1 <= snapshot["stale_days"] <= 3650, "INVALID_STALE_THRESHOLD")
    users = index(snapshot["users"], "USER", ("id", "label", "department", "status"), r"demo-[0-9]{3}")
    entitlements = index(snapshot["entitlements"], "ENTITLEMENT", ("id", "label", "owner", "allowed_departments", "privileged"), r"grp-[a-z0-9-]{2,40}")
    assignments = index(snapshot["assignments"], "ASSIGNMENT", ("id", "user_id", "entitlement_id", "granted_at", "last_used_at", "source"), r"ASG-[0-9]{3}")
    for u in users.values():
        require(matches(u["label"], r"Demo [A-Za-z -]{1,35}"), "INVALID_SYNTHETIC_NAME")
        require(isinstance(u["department"], str) and u["department"] in DEPARTMENTS, "UNKNOWN_DEPARTMENT")
        require(u["status"] in ("ACTIVE", "TERMINATED"), "INVALID_USER_STATUS")
    for e in entitlements.values():
        require(matches(e["label"], r"Lab [A-Za-z0-9 -]{1,50}"), "INVALID_SYNTHETIC_ENTITLEMENT")
        require(e["owner"] is None or (isinstance(e["owner"], str) and e["owner"] in OWNERS), "UNKNOWN_OWNER_LABEL")
        depts = e["allowed_departments"]
        require(isinstance(depts, list) and depts and all(isinstance(d, str) and d in DEPARTMENTS for d in depts), "UNKNOWN_ENTITLEMENT_DEPARTMENT")
        require(len(set(depts)) == len(depts) and type(e["privileged"]) is bool, "INVALID_ENTITLEMENT_POLICY")
    pair_seen = set()
    for a in assignments.values():
        require(matches(a["user_id"], r"demo-[0-9]{3}"), "INVALID_SYNTHETIC_SUBJECT_ID")
        require(isinstance(a["entitlement_id"], str) and a["entitlement_id"] in entitlements, "UNKNOWN_ENTITLEMENT")
        pair = (a["user_id"], a["entitlement_id"])
        require(pair not in pair_seen, "DUPLICATE_MEMBERSHIP")
        pair_seen.add(pair)
        granted = exact_date(a["granted_at"])
        require(granted <= as_of, "GRANT_AFTER_SNAPSHOT")
        if a["last_used_at"] is not None:
            used = exact_date(a["last_used_at"])
            require(granted <= used <= as_of, "USAGE_DATE_OUT_OF_RANGE")
        require(a["source"] in ("DIRECT", "INHERITED"), "UNKNOWN_MEMBERSHIP_SOURCE")
    require(isinstance(snapshot["sod_pairs"], list), "INVALID_SOD_LIST")
    seen_rules = set()
    for pair in snapshot["sod_pairs"]:
        require(isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, str) and x in entitlements for x in pair) and pair[0] != pair[1], "INVALID_SOD_PAIR")
        sorted_pair = tuple(sorted(pair))
        require(sorted_pair not in seen_rules, "DUPLICATE_SOD_PAIR")
        seen_rules.add(sorted_pair)
    return as_of, users, entitlements, assignments


def scan(snapshot):
    """Read-only deterministic risk flags; absent or uncertain evidence is not proof of misuse."""
    as_of, users, entitlements, assignments = validate(snapshot)
    by_user = {}
    for a in assignments.values():
        by_user.setdefault(a["user_id"], {})[a["entitlement_id"]] = a["id"]
    conflicts = []
    for user, grants in sorted(by_user.items()):
        for pair in sorted(tuple(sorted(p)) for p in snapshot["sod_pairs"]):
            if all(group in grants for group in pair):
                conflicts.append({"user_id": user, "entitlements": list(pair), "assignments": sorted(grants[group] for group in pair)})
    conflict_ids = {aid for c in conflicts for aid in c["assignments"]}
    rows = []
    for aid, a in sorted(assignments.items()):
        user, resource = users.get(a["user_id"]), entitlements[a["entitlement_id"]]
        flags = []
        if user is None: flags.append("ORPHANED_SUBJECT")
        elif user["status"] == "TERMINATED": flags.append("INACTIVE_SUBJECT")
        elif user["department"] not in resource["allowed_departments"]: flags.append("OVERPRIVILEGED")
        if resource["owner"] is None: flags.append("OWNER_UNKNOWN")
        if resource["privileged"]: flags.append("PRIVILEGED_ENTITLEMENT")
        if a["source"] == "INHERITED": flags.append("INHERITED_ACCESS")
        age = None if a["last_used_at"] is None else (as_of - exact_date(a["last_used_at"])).days
        if age is None: flags.append("USAGE_UNKNOWN")
        elif age >= snapshot["stale_days"]: flags.append("STALE_ACCESS")
        if aid in conflict_ids: flags.append("SOD_CONFLICT")
        flags.sort()
        if ESCALATE_ONLY.intersection(flags): recommendation = "ESCALATE"
        elif NO_KEEP.intersection(flags) or "STALE_ACCESS" in flags: recommendation = "REVIEW_REMOVE"
        elif "SOD_CONFLICT" in flags: recommendation = "RESOLVE_SOD"
        else: recommendation = "REVIEW_KEEP"
        rows.append({"assignment_id": aid, "user_id": a["user_id"], "user_status": user["status"] if user else "UNKNOWN",
                     "department": user["department"] if user else None, "entitlement_id": a["entitlement_id"],
                     "source": a["source"], "reviewer": resource["owner"] or FALLBACK,
                     "last_used_at": a["last_used_at"], "days_since_observed_use": age,
                     "flags": flags, "recommendation": recommendation})
    return {"review_id": snapshot["review_id"], "as_of": snapshot["as_of"], "snapshot_sha256": sha(snapshot),
            "assignment_count": len(rows), "flagged_assignment_count": sum(bool(r["flags"]) for r in rows),
            "risk_counts": dict(sorted(Counter(f for r in rows for f in r["flags"]).items())),
            "sod_conflicts": conflicts, "assignments": rows}


def template(snapshot):
    report = scan(snapshot)
    return {"review_id": report["review_id"], "snapshot_sha256": report["snapshot_sha256"],
            "decisions": [{"assignment_id": a["assignment_id"], "reviewer": a["reviewer"], "decision": "",
                           "justification": ""} for a in report["assignments"]]}


def plan(snapshot, attestations):
    report = scan(snapshot)
    fields(attestations, ("review_id", "snapshot_sha256", "decisions"), "ATTESTATION")
    require(attestations["review_id"] == report["review_id"] and attestations["snapshot_sha256"] == report["snapshot_sha256"], "STALE_REVIEW_SNAPSHOT: create a new review")
    provided = attestations["decisions"]
    require(isinstance(provided, list), "INVALID_DECISION_LIST")
    rows = {r["assignment_id"]: r for r in report["assignments"]}
    decisions = {}
    for d in provided:
        fields(d, ("assignment_id", "reviewer", "decision", "justification"), "DECISION")
        aid = d["assignment_id"]
        require(isinstance(aid, str) and aid in rows, "UNKNOWN_DECISION_ASSIGNMENT")
        require(aid not in decisions, "DUPLICATE_DECISION")
        r = rows[aid]
        require(d["reviewer"] == r["reviewer"], "REVIEWER_NOT_AUTHORIZED")
        require(isinstance(d["decision"], str) and d["decision"] in CHOICES, "INVALID_DECISION: KEEP, REMOVE, ESCALATE")
        reason = d["justification"]
        require(isinstance(reason, str) and 12 <= len(reason.strip()) <= 240 and '\n' not in reason and '\r' not in reason, "JUSTIFICATION_REQUIRED: 12-240 characters, one line")
        decision = d["decision"]
        require(not ESCALATE_ONLY.intersection(r["flags"]) or decision == "ESCALATE", "ESCALATION_REQUIRED: unresolved evidence or sensitive access")
        require(not NO_KEEP.intersection(r["flags"]) or decision != "KEEP", "KEEP_NOT_ALLOWED: inactive or outside role")
        decisions[aid] = {**d, "justification": reason.strip()}
    require(set(decisions) == set(rows), "INCOMPLETE_ATTESTATION: review every assignment")
    unresolved_sod = []
    for conflict in report["sod_conflicts"]:
        ds = [decisions[aid]["decision"] for aid in conflict["assignments"]]
        require(ds != ["KEEP", "KEEP"], "SOD_UNRESOLVED: cannot keep both conflicting entitlements")
        if "REMOVE" not in ds:
            unresolved_sod.append(conflict)
    kept, removals, escalated = [], [], []
    for aid, d in sorted(decisions.items()):
        r = rows[aid]
        base = {"assignment_id": aid, "user_id": r["user_id"], "entitlement_id": r["entitlement_id"],
                "reviewer": d["reviewer"], "decision": d["decision"], "justification": d["justification"], "flags": r["flags"]}
        if d["decision"] == "KEEP": kept.append(base)
        elif d["decision"] == "ESCALATE": escalated.append({**base, "next_step": "Obtain evidence or specialist review; no membership change proposed."})
        else:
            removals.append({**base, "proposed_action": "REMOVE_DIRECT_MEMBERSHIP_ONLY", "preconditions": ["Re-query current account and entitlement IDs", "Verify direct, non-privileged membership and current business need", "Confirm fresh authorized change ticket before any write"],
                             "postcondition": "Verify direct membership absent; reconcile effective access separately."})
    core = {"review_id": report["review_id"], "as_of": report["as_of"], "snapshot_sha256": report["snapshot_sha256"],
            "attestation_sha256": sha([decisions[a] for a in sorted(decisions)]),
            "assignment_count": len(rows), "attested_count": len(decisions),
            "counts": {"keep": len(kept), "remove": len(removals), "escalate": len(escalated)},
            "retained_access": kept, "proposed_removals": removals, "unresolved_escalations": escalated,
            "unresolved_sod_conflicts": unresolved_sod, "directory_writes": 0}
    return {"status": "DRAFT_PLAN_ONLY", "plan_sha256": sha(core), **core}


def approval_phrase(draft):
    return "APPROVE " + draft["review_id"] + " " + draft["plan_sha256"][:12]


def approve(snapshot, attestations, actor, confirmation, expected_hash=None):
    require(actor == APPROVER, "APPROVER_NOT_AUTHORIZED: only approver-security")
    draft = plan(snapshot, attestations)
    require(expected_hash is None or draft["plan_sha256"] == expected_hash, "PLAN_CHANGED_REVIEW_AGAIN")
    require(confirmation == approval_phrase(draft), "HUMAN_CONFIRMATION_REQUIRED")
    return {**draft, "status": "APPROVED_PLAN_ONLY_NOT_EXECUTED", "approved_by_simulated_actor": actor,
            "approved_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "approval_scope": "Only the listed proposed removals; escalations remain unresolved. No live authorization or operation.",
            "directory_writes": 0}


def print_json(obj):
    print(json.dumps(obj, indent=2, sort_keys=True))


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fixture", type=Path, default=FIXTURE, help="synthetic campaign JSON")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("scan", help="deterministic risk report, read-only")
    sub.add_parser("template", help="generate a blank snapshot-bound reviewer attestation")
    review = sub.add_parser("review", help="validate reviewer decisions and preview proposed remediation")
    review.add_argument("--decisions", type=Path, required=True)
    a = sub.add_parser("approve", help="human-confirm a plan; NEVER executes it")
    a.add_argument("--decisions", type=Path, required=True)
    a.add_argument("--actor", required=True)
    a.add_argument("--output", type=Path, required=True, help="new JSON file; never overwrites")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        snapshot = load(args.fixture)
        if args.command == "scan": print_json(scan(snapshot))
        elif args.command == "template": print_json(template(snapshot))
        elif args.command == "review": print_json(plan(snapshot, load(args.decisions)))
        else:
            require(args.actor == APPROVER, "APPROVER_NOT_AUTHORIZED: only approver-security")
            require(not args.output.exists(), "OUTPUT_ALREADY_EXISTS: choose a new file")
            draft = plan(snapshot, load(args.decisions))
            print_json(draft)
            try:
                confirmation = input("Type " + approval_phrase(draft) + " after reviewing the exact plan: ")
            except EOFError:
                confirmation = ""
            # Refresh both inputs after the prompt to reject stale/silently changed evidence.
            approved = approve(load(args.fixture), load(args.decisions), args.actor, confirmation, draft["plan_sha256"])
            with args.output.open("x", encoding="utf-8") as stream:
                json.dump(approved, stream, indent=2, sort_keys=True)
                stream.write("\n")
            print(f"Saved simulation-only approved plan: {args.output.name}. No access was changed.")
        return 0
    except (ReviewError, OSError) as exc:
        print("STOP: " + str(exc), file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
