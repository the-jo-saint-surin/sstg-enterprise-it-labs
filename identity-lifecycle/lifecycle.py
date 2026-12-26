#!/usr/bin/env python3
"""Offline Microsoft Entra-style joiner/mover/leaver simulator. No network/API calls."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys

ROOT_HASH = "0" * 64
ROLE_GROUPS = {
    "operations": ("lab-all-staff", "lab-operations-read"),
    "support": ("lab-all-staff", "lab-support-tickets"),
    "finance": ("lab-all-staff", "lab-finance-read"),
}
ACTORS = {
    "hr-jules": {"request", "read"},
    "manager-sam": {"request", "read"},
    "security-morgan": {"approve", "read"},
    "iam-riley": {"init", "apply", "read"},
    "auditor-alex": {"read"},
}
USER_RE = re.compile(r"demo-[0-9]{3}\Z")
CHANGE_RE = re.compile(r"CHG-[0-9]{4,8}\Z")
NAME_RE = re.compile(r"Demo [A-Za-z -]{1,40}\Z")

class LabError(Exception):
    """A fail-closed validation or authorization error."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def require_actor(actor, permission):
    if permission not in ACTORS.get(actor, set()):
        raise LabError("ACTOR_NOT_AUTHORIZED")


def check_change(change_id):
    if not CHANGE_RE.fullmatch(change_id):
        raise LabError("INVALID_CHANGE_ID: use CHG-1234")


def make_user(uid, name, dept, *, protected=False):
    return {"id": uid, "display_name": name, "upn": uid + "@lab.invalid",
            "department": dept, "enabled": True,
            "groups": list(ROLE_GROUPS[dept]) if not protected else ["lab-protected-reference"],
            "active_sessions": 2 if not protected else 0, "protected": protected}


def seed_users():
    return {u["id"]: u for u in [make_user("demo-001", "Demo Avery", "operations"),
                                 make_user("demo-002", "Demo Casey", "support"),
                                 make_user("demo-999", "Demo Protected", "operations", protected=True)]}


def validate_intent(intent):
    if set(intent) != {"action", "user", "display_name", "department"}:
        raise LabError("INVALID_INTENT_FIELDS")
    action, uid, name, dept = (intent[k] for k in ("action", "user", "display_name", "department"))
    if action not in {"joiner", "mover", "leaver"}:
        raise LabError("INVALID_ACTION")
    if not isinstance(uid, str) or not USER_RE.fullmatch(uid):
        raise LabError("INVALID_SYNTHETIC_ID: use demo-123")
    if uid == "demo-999":
        raise LabError("PROTECTED_ACCOUNT")
    if action == "joiner":
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            raise LabError("INVALID_SYNTHETIC_NAME: use 'Demo Example'")
    elif name is not None:
        raise LabError("DISPLAY_NAME_ONLY_FOR_JOINER")
    if action in {"joiner", "mover"}:
        if dept not in ROLE_GROUPS:
            raise LabError("DEPARTMENT_NOT_ALLOWLISTED")
    elif dept is not None:
        raise LabError("DEPARTMENT_NOT_ALLOWED_FOR_LEAVER")


def build_plan(users, intent):
    """Deterministic plan, no IO and no mutation of the existing directory."""
    validate_intent(intent)
    action, uid, name, dept = (intent[k] for k in ("action", "user", "display_name", "department"))
    before = deepcopy(users.get(uid))
    if action == "joiner":
        if before is not None:
            raise LabError("USER_ALREADY_EXISTS: never overwrite or reactivate automatically")
        after = make_user(uid, name, dept)
        after["active_sessions"] = 0
    else:
        if before is None:
            raise LabError("USER_NOT_FOUND")
        if before["protected"]:
            raise LabError("PROTECTED_ACCOUNT")
        if not before["enabled"]:
            raise LabError("USER_NOT_ACTIVE")
        if before["department"] not in ROLE_GROUPS or set(before["groups"]) != set(ROLE_GROUPS[before["department"]]):
            raise LabError("GROUP_DRIFT: investigate before changing access")
        after = deepcopy(before)
        if action == "mover":
            if before["department"] == dept:
                raise LabError("NO_CHANGE: already in requested department")
            after["department"] = dept
            after["groups"] = list(ROLE_GROUPS[dept])
        else:
            # Do not delete the account. Disable, revoke synthetic sessions and remove access.
            after["enabled"] = False
            after["groups"] = []
            after["active_sessions"] = 0
    return {"intent": deepcopy(intent), "before": before, "after": after,
            "groups_add": sorted(set(after["groups"]) - set((before or {}).get("groups", []))),
            "groups_remove": sorted(set((before or {}).get("groups", [])) - set(after["groups"]))}


def assert_current(users, plan):
    # A second request may have changed the record after approval. Re-plan/reapprove, never blindly apply.
    if users.get(plan["intent"]["user"]) != plan["before"]:
        raise LabError("STALE_PLAN: request a new change and approval")
    if build_plan(users, plan["intent"]) != plan:
        raise LabError("STALE_PLAN: policy or planned state changed")


def replay(rows):
    """Derive directory and workflow state entirely from verified event records."""
    users, changes = {}, {}
    for i, event in enumerate(rows):
        kind, actor, payload = event["kind"], event["actor"], event["payload"]
        if i == 0:
            require_actor(actor, "init")
            if kind != "initialized" or payload != {"users": seed_users()}:
                raise LabError("INVALID_SEED_EVENT")
            users = deepcopy(payload["users"])
            continue
        if kind == "rejected":
            # A rejected attempt never changes directory/request state.
            continue
        cid = payload["change_id"]
        check_change(cid)
        if kind == "requested":
            require_actor(actor, "request")
            plan = payload["plan"]
            if cid in changes or payload["plan_hash"] != digest(plan) or build_plan(users, plan["intent"]) != plan:
                raise LabError("INVALID_REQUEST_EVENT")
            changes[cid] = {"status": "PENDING", "requester": actor, "plan": plan, "plan_hash": payload["plan_hash"]}
        elif kind == "approved":
            require_actor(actor, "approve")
            c = changes.get(cid)
            if not c or c["status"] != "PENDING" or c["requester"] == actor or c["plan_hash"] != payload["plan_hash"]:
                raise LabError("INVALID_APPROVAL_EVENT")
            assert_current(users, c["plan"])
            c.update(status="APPROVED", approved_by=actor)
        elif kind == "applied":
            require_actor(actor, "apply")
            c = changes.get(cid)
            if not c or c["status"] != "APPROVED" or actor in {c["requester"], c["approved_by"]} or c["plan_hash"] != payload["plan_hash"]:
                raise LabError("INVALID_APPLY_EVENT")
            assert_current(users, c["plan"])
            users[c["plan"]["intent"]["user"]] = deepcopy(c["plan"]["after"])
            c.update(status="APPLIED", applied_by=actor)
        else:
            raise LabError("UNKNOWN_JOURNAL_EVENT")
    return users, changes


class Journal:
    """Local append-only-style JSONL event log. No real identity or trust boundary."""
    def __init__(self, path):
        self.path = Path(path)
        self.lock = self.path.with_name(self.path.name + ".lock")

    @contextmanager
    def exclusive(self):
        # Portable single-writer lock; also serialize reads to avoid reading an incomplete append.
        try:
            fd = os.open(self.lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise LabError("LAB_LOCKED: wait for running process; see README for crash recovery") from exc
        try:
            os.close(fd)
            yield
        finally:
            self.lock.unlink()

    def read(self):
        if not self.path.is_file():
            raise LabError("NOT_INITIALIZED: run init first")
        raw = self.path.read_bytes()
        if not raw or not raw.endswith(b"\n"):
            raise LabError("INCOMPLETE_JOURNAL: do not edit the log")
        rows, previous = [], ROOT_HASH
        try:
            for index, line in enumerate(raw.splitlines(), 1):
                record = json.loads(line)
                body = {k: v for k, v in record.items() if k != "hash"}
                if set(body) != {"seq", "time_utc", "actor", "kind", "payload", "previous_hash"}:
                    raise LabError("JOURNAL_SCHEMA_MISMATCH")
                if body["seq"] != index or body["previous_hash"] != previous or digest(body) != record.get("hash"):
                    raise LabError("JOURNAL_HASH_MISMATCH")
                rows.append(record)
                previous = record["hash"]
            replay(rows)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise LabError("INVALID_JOURNAL_CONTENT") from exc
        return rows

    def append(self, rows, actor, kind, payload, initializing=False):
        body = {"seq": len(rows) + 1, "time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "actor": actor, "kind": kind, "payload": payload,
                "previous_hash": rows[-1]["hash"] if rows else ROOT_HASH}
        rec = {**body, "hash": digest(body)}
        # Validate the candidate event's authorization AND projected state BEFORE writing.
        replay([*rows, rec])
        mode = "xb" if initializing else "ab"
        with self.path.open(mode) as stream:
            stream.write(canonical(rec) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        return rec


class Lab:
    def __init__(self, path):
        self.journal = Journal(path)

    def init(self, actor):
        require_actor(actor, "init")
        with self.journal.exclusive():
            if self.journal.path.exists():
                raise LabError("ALREADY_INITIALIZED: choose a new lab file")
            self.journal.append([], actor, "initialized", {"users": seed_users()}, initializing=True)
        return "Initialized synthetic directory. No live tenant."

    def transact(self, actor, cid, operation):
        with self.journal.exclusive():
            rows = self.journal.read()
            users, changes = replay(rows)
            try:
                return operation(rows, users, changes)
            except LabError as exc:
                # Record only non-sensitive synthetic identifiers and a short code.
                safe_cid = cid if isinstance(cid, str) and CHANGE_RE.fullmatch(cid) else None
                self.journal.append(rows, actor if actor in ACTORS else "unrecognized", "rejected",
                                    {"change_id": safe_cid, "reason": str(exc).split(":")[0]})
                raise

    def request(self, actor, cid, intent):
        def op(rows, users, changes):
            require_actor(actor, "request")
            check_change(cid)
            validate_intent(intent)
            if cid in changes:
                if changes[cid]["plan"]["intent"] != intent or changes[cid]["requester"] != actor:
                    raise LabError("CHANGE_ID_CONFLICT")
                return {"status": changes[cid]["status"], "idempotent": True, "plan": changes[cid]["plan"]}
            plan = build_plan(users, intent)
            self.journal.append(rows, actor, "requested", {"change_id": cid, "plan": plan, "plan_hash": digest(plan)})
            return {"status": "PENDING", "plan": plan, "plan_hash": digest(plan)}
        return self.transact(actor, cid, op)

    def approve(self, actor, cid, confirmation):
        def op(rows, users, changes):
            require_actor(actor, "approve")
            check_change(cid)
            c = changes.get(cid)
            if not c:
                raise LabError("CHANGE_NOT_FOUND")
            if c["status"] in {"APPROVED", "APPLIED"}:
                return {"status": c["status"], "idempotent": True}
            if actor == c["requester"]:
                raise LabError("SEPARATION_OF_DUTIES")
            assert_current(users, c["plan"])
            # Explicit, plan-bound confirmation. Do not keep the lock while awaiting human input.
            expected = "APPROVE " + cid + " " + c["plan_hash"][:12]
            if confirmation != expected:
                raise LabError("HUMAN_CONFIRMATION_REQUIRED")
            self.journal.append(rows, actor, "approved", {"change_id": cid, "plan_hash": c["plan_hash"]})
            return {"status": "APPROVED", "plan_hash": c["plan_hash"]}
        return self.transact(actor, cid, op)

    def apply(self, actor, cid, execute=False):
        def op(rows, users, changes):
            require_actor(actor, "apply")
            check_change(cid)
            c = changes.get(cid)
            if not c:
                raise LabError("CHANGE_NOT_FOUND")
            if c["status"] == "APPLIED":
                return {"status": "ALREADY_APPLIED", "idempotent": True, "directory_changed": False}
            assert_current(users, c["plan"])
            if not execute:
                return {"mode": "DRY_RUN", "status": c["status"], "directory_changed": False,
                        "plan": c["plan"], "plan_hash": c["plan_hash"]}
            if c["status"] != "APPROVED":
                raise LabError("APPROVAL_REQUIRED")
            if actor in {c["requester"], c["approved_by"]}:
                raise LabError("SEPARATION_OF_DUTIES")
            # Single event is the commit. The directory is a projection of this same event log.
            self.journal.append(rows, actor, "applied", {"change_id": cid, "plan_hash": c["plan_hash"]})
            return {"status": "APPLIED", "directory_changed": True, "after": c["plan"]["after"]}
        return self.transact(actor, cid, op)

    def read(self, actor, *, changes=False, audit=False):
        require_actor(actor, "read")
        with self.journal.exclusive():
            rows = self.journal.read()
            users, chgs = replay(rows)
        if changes:
            return chgs
        if audit:
            return {"hash_chain_verified": True, "event_count": len(rows), "events": rows}
        return users


def show(value):
    print(json.dumps(value, indent=2, sort_keys=True))


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--journal", default="demo_directory.jsonl", help="local synthetic JSONL event journal")
    s = p.add_subparsers(dest="command", required=True)
    def command(name, permission, msg):
        sub = s.add_parser(name, help=msg)
        # Accept actor name for explicit denial logs; it is only a simulation identity.
        sub.add_argument("--actor", required=True, help=f"synthetic actor with {permission} permission")
        return sub
    command("init", "init", "initialize new synthetic lab; never overwrites")
    req = command("request", "request", "record a proposed change; no directory mutation")
    req.add_argument("action", choices=("joiner", "mover", "leaver"))
    req.add_argument("--change", required=True)
    req.add_argument("--user", required=True)
    req.add_argument("--name", help="synthetic display name beginning Demo; joiner only")
    req.add_argument("--department", choices=sorted(ROLE_GROUPS), help="joiner/mover only")
    apr = command("approve", "approve", "review and explicitly confirm the exact plan")
    apr.add_argument("--change", required=True)
    app = command("apply", "apply", "dry-run by default; --execute requires prior approval")
    app.add_argument("--change", required=True)
    app.add_argument("--execute", action="store_true", help="commit approved simulated change")
    command("directory", "read", "read the projected directory")
    command("changes", "read", "read requests and approval status")
    command("audit", "read", "verify journal chain and print events")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    lab = Lab(args.journal)
    try:
        if args.command == "init":
            show(lab.init(args.actor))
        elif args.command == "request":
            show(lab.request(args.actor, args.change, {"action": args.action, "user": args.user,
                                                     "display_name": args.name, "department": args.department}))
        elif args.command == "approve":
            # Read-only preview first. Recheck authorization, hash and freshness at approval commit.
            require_actor(args.actor, "approve")
            changes = lab.read(args.actor, changes=True)
            if args.change not in changes:
                raise LabError("CHANGE_NOT_FOUND")
            c = changes[args.change]
            show({"status": c["status"], "plan": c["plan"], "plan_hash": c["plan_hash"]})
            if c["status"] != "PENDING":
                show({"status": c["status"], "idempotent": True})
            else:
                phrase = "APPROVE " + args.change + " " + c["plan_hash"][:12]
                try:
                    confirmation = input(f"Type {phrase} to record simulated human approval: ")
                except EOFError:
                    confirmation = ""
                show(lab.approve(args.actor, args.change, confirmation))
        elif args.command == "apply":
            show(lab.apply(args.actor, args.change, execute=args.execute))
        elif args.command == "directory":
            show(lab.read(args.actor))
        elif args.command == "changes":
            show(lab.read(args.actor, changes=True))
        elif args.command == "audit":
            show(lab.read(args.actor, audit=True))
        return 0
    except (LabError, OSError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
