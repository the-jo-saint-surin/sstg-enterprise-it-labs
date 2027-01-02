# Lab 06 | Access-request fulfillment & entitlement governance

**Offline, synthetic IAM operations case study.** This extends the SSTG portfolio's identity lifecycle (joiner/mover/leaver) and point-in-time access review projects with a distinct day-to-day fulfillment workflow: business request, manager/owner approval, independent operator, time-limited access, connector drift, security-approved reconciliation, recertification, audited expiration. No employer data, vendor licenses, network calls, authentication credentials, real Entra/SailPoint/Okta access, or live account changes.

## Why this matters to IAM roles

| Target role | Work demonstrated |
|---|---|
| Access Provisioning Specialist | Intake, requester validation, two-stage approval, authorized provisioning, post-change verification, expiration, service ticket evidence |
| IAM Analyst / Client Access | Review ownership and need; remove unused access only through accountable approvals; investigate stale, excess and orphaned entitlements |
| Identity Security Analyst | Separation of duties (SoD), least privilege, time-bounded access, independent control approval and escalation |
| IAM Operations Analyst | Reconcile desired/observed membership; handle duplicate requests, stale plan, missing/extra access and unresolved exception without blindly granting access |

These are transferable skills, **not claims of experience operating a named vendor's production software.** The actual implementation is standard-library Python 3.10+.

## Workflow

```mermaid
flowchart LR
    A["Subject request + business justification"] --> B["Manager approves"]
    B --> C["Application owner approves"]
    C --> D["Independent IAM operator checks SoD and expiry"]
    D --> E["Synthetic observed membership"]
    D --> F["Approved grant inventory"]
    E --> G["Auditor compares desired vs observed"]
    F --> G
    G --> H["Security approves exact plan hash"]
    H --> I["Independent operator applies unchanged plan"]
    I --> J["Verify residual differences"]
    K["App-owner recertification"] --> F
    L["Expiry service"] --> F
    L --> E
    A --> M["Hash-linked attempt journal"]
    J --> M
    K --> M
```

## Reproduce the evidence (5–8 minutes)

From the lab directory:

```sh
python3 -B -m unittest discover -v
python3 -B entitlement_governance.py
python3 -B entitlement_governance.py --output my_report.json
```

The CLI refuses to overwrite an existing output. All decisions are explicitly recorded in `scenario.json` with immutable request/plan digests generated from synthetic payloads. Inspect it before experimenting; the included `expected_report.json` contains each attempted event (including failures), exact approvals, grants, all reconciliation plans, and hash-linked evidence.

To see a concise audit:

```sh
python3 -B -c 'import json; r=json.load(open("expected_report.json")); print(r["summary"]); print("Missing:",r["missing"],"Excess:",r["excess"]); print(*[(a["event"]["id"], a["event"]["kind"], a["outcome"],a["result"].get("reason","")) for a in r["audit"]],sep="\n")'
```

### Analyst walkthrough

1. **EV-001–008:** An active Finance employee requests payment submission access for eight hours. Owner-before-manager, subject self-approval, provisioning with one decision, and wrong approval digest each fail. After valid independent approvals, the IAM operator provisions and checks the observed grant. Exact replay of EV-008 is a no-op; no duplicate.
2. **EV-010–011:** Reject Finance payment approval access because the employee already holds payment submission. Reject an inactive identity's request. A second active staff member independently acquires Helpdesk L2 access (EV-012–015).
3. **EV-016–025:** A connector misses the approved Helpdesk grant and introduces unexpected access. One observed identity is not in the authoritative inventory. The auditor proposes actions and flags this orphan rather than inventing a safe remedy. A further drift event makes the first approved plan stale. The operator blocks it, a fresh plan receives new approval, and reconciliation restores the valid missing membership and removes known excess access.
4. **EV-026–029:** The designated app owner attests that the Helpdesk assignment ended. The approved revision-bound remediation removes both the grant and observed membership, so later reconciliation does not restore it.
5. **EV-030–031:** Expiry service revokes Finance at the specified time, verifies absence, then generates a final plan. The final state has zero approved active grants, zero missing memberships, and one unresolved observed orphan. This is an explicit manual escalation, not forged proof of remediation.

Expected output: **31 attempts, 23 applied, 7 blocked, 1 no-op; 23 automated tests.** The final unresolved orphan is intentional. The report is fully deterministic for the provided fixture. “Applied” means local modeled event, not a real external change.

## Evidence and safe failure

- Role eligibility and permitted duration are checked at intake; entitlement conflict is checked again at execution against both approved and observed access.
- Manager and designated application owner must act in sequence and be distinct from requester and one another; provisioning operator is independent and must use the exact approved request hash.
- Security approver cannot be the auditor who prepares a change plan. Operator cannot be either. Plan binds its exact payload to a state revision. Changed state or wrong digest rejects execution. Planned additions are revalidated at execution; projected SoD is checked before applying.
- A review decision to remove a specific grant does not simply disappear from history. A later approved remediation revokes it rather than letting the next synchronization recreate it.
- Expiry is explicit: advancing fixture time alone expires desired rights, while an expiry service or approved reconciliation is required to clear modeled observed rights.
- Unknown identities and entitlements are flagged, not automatically acted on. An unresolved exception remains visible in the report.
- Exact replay is idempotent; reuse of an event ID with different payload is blocked. Every attempt produces a sequence, event, outcome, result, prior hash and hash.

## Production boundaries and tradeoffs

The authorization actor labels, time and directory are controlled fixture data, not authenticated identities or connected business systems. The journal is hash-linked, not cryptographically signed or tamper-proof: someone able to rewrite the whole chain can rehash it. Use protected externally retained logs, immutable event storage, source-system authentication, actual connector postcondition checks and independently authenticated approvals for production. This lab models direct access only; nested groups, app-native roles, inherited access, eventual consistency, retries, network errors, partial writes, actual session/token revocation, and vendor-specific policy/licensing are not modeled. The reconciliation policy is illustrative, conservative and may block a plan if a preexisting SoD conflict remains. A real analyst would preserve evidence, route the exception to an authorized owner, reassess the live state, and verify effective access through all applicable paths. Never deploy the training fixture as production code.

See [interview rehearsal](INTERVIEW_GUIDE.md) for how to demonstrate the lab accurately.
