# IDENTITY GOVERNANCE | ACCESS REVIEW & ATTESTATION LAB

![Access review and attestation workflow](../docs/SSTG_VISUAL_04_IDENTITY_GOVERNANCE.png)

**Project 2 of the IAM portfolio. Offline, synthetic, standard-library Python.** This project is a point-in-time access review, not another joiner/mover/leaver workflow. It demonstrates how an IAM analyst reconciles access over time, identifies risk, coordinates ownership decisions and produces a controlled remediation plan. No cloud tenant, software licenses, credentials or network calls; **no entitlement is changed by the lab**.

## What you are practicing

```text
Synthetic HR + entitlement + access inventory
                     |
          risk scan / evidence quality
                     |
         one reviewer per assignment
        KEEP / REMOVE / ESCALATE + reason
                     |
    check coverage, reviewer authority, SoD
                     |
         preview exact action plan + hash
                     |
     independent human approval of plan ONLY
                     |
         report for future authorized work
                  NO WRITES
```

**IAM vocabulary:** Access review/recertification asks whether an identity still needs a resource. Attestation is a reviewer's documented decision and justification. Separation of duties (SoD) prevents one person from holding conflicting functions. A finding is evidence requiring review, not proof of misconduct. A recommendation does not authorize its execution.

## 1. Start the lab on your personal computer

Extract `IDENTITY_GOVERNANCE_ACCESS_REVIEW_LAB.zip`; open Terminal in the extracted `identity-governance-review` folder. Python 3.10+ recommended. macOS/Linux commands:

```bash
python3 --version
python3 -m unittest discover -v
python3 access_review.py scan
```

The built-in fixture uses a fixed synthetic campaign date of December 1, 2026, and an illustrative 90-day membership-use threshold. The expected output is in `fixtures/expected_scan.json`. It is deterministic and contains 11 assignments, 10 flagged assignments and one SoD pair. Some rows have multiple findings, so the individual flag counts exceed the number of flagged rows.

| Assignment | Evidence to investigate | Example review decision |
|---|---|---|
| ASG-001 | Operations access appropriate and recently used | KEEP |
| ASG-002 | Operations employee holds finance request privilege | REMOVE |
| ASG-003 | Support membership unused for at least 90 days (synthetic usage signal) | REMOVE, after owner confirms no need |
| ASG-004, ASG-005 | One employee holds both finance request and approval functions | KEEP request; REMOVE approval |
| ASG-006 | Terminated worker still has direct finance access | REMOVE; coordinate broader offboarding separately |
| ASG-007 | No reliable usage observation supplied | ESCALATE; do not equate missing evidence with inactivity |
| ASG-008 | Resource has no owner | ESCALATE to governance fallback |
| ASG-009 | Assignment refers to an identity not in inventory, also flagged stale | ESCALATE to reconcile authoritative identity source |
| ASG-010 | Entitlement inherited through another source | ESCALATE; determine upstream membership |
| ASG-011 | Privileged finance entitlement | ESCALATE to specialist review |

These are fabricated identities and group labels; none are actual Entra roles or memberships. Source-of-truth accuracy, business need and actual entitlement semantics need confirmation even for the routine-looking rows. The reviewer examples are training decisions, not real approvals.

## 2. Learn how to attest the entire campaign

Generate an empty snapshot-bound attestation file, then open it in a text editor:

```bash
python3 access_review.py template > my_reviewer_decisions.json
```

For each assignment, use `KEEP`, `REMOVE` or `ESCALATE` and enter your own specific justification (12–240 characters, one line). The template includes the assigned reviewer label. `reviewer-ops`, `reviewer-support` and `reviewer-finance` are resource owners in this fixture; `reviewer-governance` is the fallback for an unknown owner. The independent plan approver is `approver-security`. These are **simulated labels, not authenticated identities**; a local user can impersonate them. There is no actual group permission or reviewer sign-in.

For the first walkthrough, review `fixtures/sample_reviewer_decisions.json` and run:

```bash
python3 access_review.py review --decisions fixtures/sample_reviewer_decisions.json
```

Then practice independently with your filled `my_reviewer_decisions.json`:

```bash
python3 access_review.py review --decisions my_reviewer_decisions.json
```

No changes are made. Every assignment must be reviewed exactly once, by its designated reviewer, against the same snapshot digest. For this training policy, a known direct, non-privileged membership may be proposed for removal; unresolved identity, owner or usage evidence, inherited memberships and privileged access must be escalated. Out-of-role and terminated users cannot be marked KEEP. Both conflicting SoD entitlements cannot be kept. A SoD conflict without an actual proposed removal is explicitly recorded as unresolved if at least one reviewer escalates.

## 3. Approve only the remediation plan

After understanding the sample decisions, run:

```bash
python3 access_review.py approve --decisions fixtures/sample_reviewer_decisions.json --actor approver-security --output approved_plan.json
```

Inspect the displayed plan. Type the exact phrase the program displays (`APPROVE REV-2026-Q4 <12-character-plan-hash>`) only if you agree. With wrong input or an unauthorized actor, approval stops. The CLI reloads the campaign and decisions after your input and refuses a changed plan. No fixture is modified, and an existing output file is never overwritten by the CLI. `approved_plan.json` contains a UTC timestamp and the exact plan digest, attested decisions, proposed direct-membership removals, and separate unresolved escalations. **It is not an actual change ticket or proof of removal.**

Verify sample results by opening that JSON file: 2 KEEP, 4 REMOVE proposals (ASG-002/003/005/006), 5 ESCALATE, `directory_writes: 0`, status `APPROVED_PLAN_ONLY_NOT_EXECUTED`. The one SoD conflict is resolved only prospectively if the approved removal is later performed and verified. `fixtures/expected_draft_plan.json` is the deterministic preview without approval. The approved plan uses a current timestamp, so it is not byte-identical each time.

## 4. Teach the controls back

- Change ASG-007 to REMOVE in a copy of the sample attestation. Why is unknown usage different from stale usage? The plan must fail.
- Change ASG-004 and ASG-005 to KEEP. Why is this incompatible with SoD? The plan must fail.
- Change the reviewer for ASG-001 to `reviewer-finance`. Why is ownership material? The plan must fail.
- Change the campaign date in a copy and pass `--fixture my_campaign.json` before the command. Why must the snapshot be re-attested rather than reusing old decisions?
- Examine each proposed action's preconditions and postcondition. The lab makes no membership changes. After a real approved operation, effective access still needs independent verification, including nested groups, application roles, other access paths and source system ownership.

## Mapping to real Microsoft Entra / Microsoft Graph

Microsoft Entra access reviews can evaluate group, application or role access using assigned reviewers and configured settings. This custom offline exercise is not the Entra product and its policy/fixtures are not Microsoft's built-in recommendations. It deliberately requires independent plan approval and does not automate remediation. Actual tenant capabilities vary by licensing, access-review setting, role and resource; do not use employer data or run live API calls based on this project.

- [Microsoft Entra access reviews overview](https://learn.microsoft.com/en-us/entra/id-governance/access-reviews-overview) and [deployment planning](https://learn.microsoft.com/en-us/entra/id-governance/deploy-access-reviews): define scope, cadence, owners/reviewers, review policy and outcomes. Confirm actual license and requirements; some inactive-user or affiliation-recommendation features need ID Governance licensing.
- [List review decisions, Microsoft Graph v1.0](https://learn.microsoft.com/en-us/graph/api/accessreviewinstance-list-decisions?view=graph-rest-1.0): API path `GET /identityGovernance/accessReviews/definitions/{definitionId}/instances/{instanceId}/decisions`. The documented least-privilege permission is `AccessReview.Read.All` (delegated and application), with supported role requirements for delegated calls.
- [Update an access-review decision, v1.0](https://learn.microsoft.com/en-us/graph/api/accessreviewinstancedecisionitem-update?view=graph-rest-1.0): `PATCH` a specific decision item. Current docs specify delegated `AccessReview.ReadWrite.All` with the caller assigned as reviewer; app-only updates are not supported. The documented decision values include `Approve`, `Deny`, `NotReviewed`, and `DontKnow`. Lab KEEP/REMOVE/ESCALATE are local conceptual choices, not literal requests or automatic API mappings. Review a configured instance and the product's settings before considering a live integration.
- [Manage access reviews](https://learn.microsoft.com/en-us/entra/id-governance/manage-access-review): distinguish reviewer decisions from applying results. This lab stops before applying anything. Do not use real admin credentials or assume a plan authorizes a production membership change.

Official references reviewed December 2026; no live permissions, service integration or license eligibility tested. Verify current documentation before any later, separately approved test-tenant work.

## Interview practice

After you personally complete this lab, explain in your own words: “I worked through a synthetic access recertification of 11 memberships. I distinguished out-of-role, stale, orphaned, inactive, inherited and privileged access with evidence-based review. I applied resource-owner attestation, blocked two conflicting financial entitlements from both being kept, and created a hash-bound plan requiring independent approval. The result was 4 proposed removals and 5 escalations rather than unsafe automatic removal. The program never modified a real directory.” Be transparent about the AI-assisted implementation and what you verified yourself. No claim of production Entra experience or certification.

## Verification and limitations

`python3 -m unittest discover -v` tests campaign validation, findings, all attestation states, SoD, authorization, unknown evidence, stale snapshot, approval hash, no overwrite, unchanged fixtures and actual CLI entry points. Expected scan and draft plans are included. `TEST_RESULTS.txt` records tests against Python 3.12.16 Linux; Mac/Windows and live tenant behavior were not independently tested. Hashes bind deterministic evidence and the plan, but local files and actor names are editable and not cryptographic proof of a real human's authorization. A knowledgeable user can rewrite/recompute hashes. Use authenticated reviewer identity, secured logs, retention, independently protected approval and current inventory checks for real governance.
