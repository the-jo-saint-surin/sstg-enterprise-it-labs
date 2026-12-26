# Entra identity lifecycle lab | Stage 1

![Identity lifecycle and approval workflow](../docs/SSTG_VISUAL_01_IDENTITY_LIFECYCLE.png)

**Offline, synthetic, zero-cost training demo.** No tenant connection, Microsoft Graph calls, credentials, Microsoft licensing requirement or operational identity changes. This is a first-stage portfolio project demonstrating the workflow behind identity governance, not Microsoft's actual Lifecycle Workflows product. Never enter real personal information or employer/client data.

## What you will learn in one session

```text
HR request -> proposed change (before/after + group diff)
                   |
             security review
                   |
         exact plan-bound approval
                   |
      IAM dry-run -> explicit execute
                   |
      local event log -> directory projection
                   |
        auditor verifies outcome + hash chain
```

- **Joiner:** assign only the baseline and department groups in an allowlist.
- **Mover:** remove the old department's access and add the new group's access; don't silently accumulate privilege.
- **Leaver:** model account disablement, removal of memberships and revocation of synthetic sessions. The record remains; nothing is hard-deleted.
- **Control:** independent requester, approver, operator and auditor roles; dry-run by default; current-state comparison; idempotency keys and tamper-evident history.

The five actor names are fictional and are only role labels in code, NOT authenticated identities. The local user can impersonate any label. Do not use this program as a production approval or access-control system.

## Run it (Mac terminal; Linux also straightforward)

1. Extract `Entra_Identity_Lifecycle_Lab.zip` into a private folder on your personal computer. Open Terminal in that folder (the folder containing `lifecycle.py`).
2. Run `python3 --version`. Python 3.9+ recommended; tested with 3.12.16. No pip installs or network access needed.
3. Run `python3 -m unittest discover -v` to verify the supplied tests.
4. Start the walkthrough below. Copy commands one at a time. For a fresh run, use a new journal name: e.g. put `--journal attempt2.jsonl` immediately after `lifecycle.py` on **every** command.

### 1. Initialize and examine the synthetic directory

```bash
python3 lifecycle.py init --actor iam-riley
python3 lifecycle.py directory --actor auditor-alex
```

`demo-001` works in operations, `demo-002` in support. `demo-999` is a protected reference account; the workflow refuses to modify it. All UPNs are under `lab.invalid` and never contact a real service. The seed employee accounts have two fictional active sessions each.

| Synthetic identity | Job in the exercise | Allowed commands |
|---|---|---|
| `hr-jules`, `manager-sam` | Submit business request | request, read |
| `security-morgan` | Inspect and approve the proposed change | approve, read |
| `iam-riley` | Commit an authorized simulated change | init, apply, read |
| `auditor-alex` | Inspect directory, changes and event history | read |

| Department | Baseline group | Department group |
|---|---|---|
| operations | `lab-all-staff` | `lab-operations-read` |
| support | `lab-all-staff` | `lab-support-tickets` |
| finance | `lab-all-staff` | `lab-finance-read` |

These are illustrative group labels, not actual Entra roles or entitlements. No privileged administrator group can be requested.

### 2. Joiner: create Demo Jordan

```bash
python3 lifecycle.py request joiner --actor hr-jules --change CHG-1001 --user demo-101 --name 'Demo Jordan' --department operations
python3 lifecycle.py apply --actor iam-riley --change CHG-1001
python3 lifecycle.py apply --actor iam-riley --change CHG-1001 --execute
```

The first command records a pending request. The second previews it without changing the directory. The third intentionally fails with `APPROVAL_REQUIRED`. The person is not in the directory yet.

```bash
python3 lifecycle.py approve --actor security-morgan --change CHG-1001
```

Read the planned change and hash. **Manually type the exact `APPROVE CHG-1001 <12-character-hash>` phrase shown by the program** only if you agree with the plan. Any mismatch fails.

```bash
python3 lifecycle.py apply --actor iam-riley --change CHG-1001 --execute
python3 lifecycle.py directory --actor auditor-alex
```

Confirm Jordan now has an enabled record and precisely `lab-all-staff` / `lab-operations-read`, with 0 active simulated sessions. The request, approval and execution appear as distinct events.

### 3. Mover: operations to support

```bash
python3 lifecycle.py request mover --actor hr-jules --change CHG-1002 --user demo-101 --department support
python3 lifecycle.py apply --actor iam-riley --change CHG-1002
python3 lifecycle.py approve --actor security-morgan --change CHG-1002
```

Notice the preview removes `lab-operations-read` and adds `lab-support-tickets`; the baseline stays. Type the exact displayed approval phrase.

```bash
python3 lifecycle.py apply --actor iam-riley --change CHG-1002 --execute
python3 lifecycle.py directory --actor auditor-alex
```

Verify old access is absent and only the new department entitlement remains alongside baseline.

### 4. Leaver: retain the record, remove access

```bash
python3 lifecycle.py request leaver --actor manager-sam --change CHG-1003 --user demo-101
python3 lifecycle.py apply --actor iam-riley --change CHG-1003
python3 lifecycle.py approve --actor security-morgan --change CHG-1003
```

Confirm the plan disables the account and clears group memberships and simulated sessions; type the exact displayed phrase.

```bash
python3 lifecycle.py apply --actor iam-riley --change CHG-1003 --execute
python3 lifecycle.py apply --actor iam-riley --change CHG-1003 --execute
python3 lifecycle.py directory --actor auditor-alex
python3 lifecycle.py changes --actor auditor-alex
python3 lifecycle.py audit --actor auditor-alex
```

Check Jordan still exists with `enabled: false`, empty `groups` and `active_sessions: 0`. The repeated execution reports `ALREADY_APPLIED` and changes nothing. Audit shows `hash_chain_verified: true`. The intentionally denied first execution and successful workflows are recorded. To see session revocation from a nonzero count, use a separate new journal or a new change ID to offboard seed user `demo-001` (never the protected account).

### 5. Challenges to teach back

- Try to approve with `hr-jules`. Why does that fail? Can a requester execute?
- Try requesting `demo-999` offboarding or an unapproved department. What protects the object?
- Request a mover, approve it, then apply a different approved change to the same user before executing the first. Why is the first now stale? Re-request with a new change identifier.
- In a **copy** of your JSONL journal, alter a character in a prior event without updating its hash. Verify the copied journal with `--journal copied.jsonl audit --actor auditor-alex`. Why does validation stop?

## How this maps to Microsoft Graph (reference only)

These are real **Microsoft Graph v1.0** operation mappings based on the Microsoft Learn permission tables reviewed December 2026. Permissions are operation- and property-dependent; do not grant these to an actual app based solely on this exercise. Delegated access also requires an appropriate signed-in user's Entra role or ownership. App-only permissions are granted to a workload identity with administrator consent where required. Check current docs, tenant policy, license, consent and role scope before designing a real integration. We did not test any Graph endpoint or actual Entra permissions.

| Lab action | Future live operation | Documented permissions / important limitation |
|---|---|---|
| Create joiner record | [`POST /users`](https://learn.microsoft.com/en-us/graph/api/user-post-users?view=graph-rest-1.0) | `User.Create` is listed as least privileged for delegated and application. Create a cloud-only user with required properties; use a verified tenant domain and authorized credential onboarding. For real provisioning, stage a disabled account first, assign and verify approved memberships, then separately enable it. The simulator deliberately uses `.invalid` and no password. |
| Read proposed target | [`GET /users/{id}`](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0) and [`GET /users/{id}/memberOf`](https://learn.microsoft.com/en-us/graph/api/user-list-memberof?view=graph-rest-1.0) | Read just necessary properties. For another user's direct memberships, docs list delegated `User.Read.All`, application `Directory.Read.All`; direct membership is not transitive. For user reads, application `User.Read.All` is listed. `accountEnabled` has a specific permission combination; see endpoint docs. |
| Update mover department/profile | [`PATCH /users/{id}`](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0) | `User.ReadUpdate.All` is listed as least privileged for normal updates to users (delegated work/school and application), with extra permissions for sensitive properties. Do not assume the ability to update source-of-authority synced attributes. |
| Add an approved direct group membership | [`POST /groups/{group-id}/members/$ref`](https://learn.microsoft.com/en-us/graph/api/group-post-members?view=graph-rest-1.0) | `GroupMember.ReadWrite.All` is listed for a user member, both delegated and application. Use explicit approved group object IDs; delegated role or ownership applies. Exclude privileged/role-assignable groups. |
| Remove an approved direct membership | [`DELETE /groups/{group-id}/members/{user-id}/$ref`](https://learn.microsoft.com/en-us/graph/api/group-delete-members?view=graph-rest-1.0) | `GroupMember.ReadWrite.All` is listed, delegated/application. **Never omit the final `/$ref`: with sufficient object-write permission this can delete the user object itself.** Dynamic membership changes require a different process. |
| Disable or enable an account | [`PATCH /users/{id}` with `accountEnabled`](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0) | Documented least-privilege combination is `User.EnableDisableAccount.All` plus `User.Read.All`. Supported Entra admin role requirements vary, especially privileged targets. Do not manage emergency or privileged accounts with this routine. |
| Revoke sign-in sessions | [`POST /users/{id}/revokeSignInSessions`](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0) | `User.RevokeSessions.All` is listed for delegated/application. Refresh-token/session-cookie invalidation can take minutes and external-user sessions are not revoked by this API; this isn't an instantaneous all-token or all-system kill switch. |

[Microsoft Graph permissions overview](https://learn.microsoft.com/en-us/graph/permissions-overview) and [permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference) explain delegated versus application permissions. For a live workflow, separate request/approval identity from narrowly scoped execution, use an approved non-production tenant and test principals, and confirm least-privilege boundaries and access reviews before writing an adapter.

**Do not treat the simulated single commit as a Graph transaction.** Real provisioning is multi-step: measure each response, retry only when safe, reconcile fresh reads, handle partial successes, throttling and eventual consistency, and have a documented rollback or containment policy. Offboarding should generally disable first, revoke sessions, then remove approved direct access, with escalation for app grants, device access, nested/dynamic groups, retained accounts, licenses, data retention and external systems. A failed later cleanup should not silently re-enable an offboarded account. Do not assume group removal revokes all resource access. These live tasks are intentionally not implemented.

## Journal design and limitations

`demo_directory.jsonl` is the only persistent workflow state. Each accepted request, approval and apply event is appended as one line, along with UTC timestamp, claimed actor, prior-event digest and SHA-256 hash. The projection replays the event stream and recomputes its hash chain every read. Accepted request/approval/execute events and denials handled inside workflow transactions are logged; CLI parsing or early preview failures and normal read-only operations need not append events. Repeating a completed request does not append another apply event.

The local process uses an exclusive sidecar lock, validates the complete candidate history before appending, and flushes the log. A stale plan fails instead of overwriting a changed user. Malformed or partial journal data fails closed rather than being automatically corrected. Keep old journals unchanged; for a fresh exercise choose a new filename. If the process crashes and leaves `*.lock`, verify no lab process is running before removing only that lock in the private directory, then validate your journal; if corrupt, preserve it and start a new lab instead of editing history. Keep code and role policy unchanged for a journal; changing policy could invalidate historic replay and requires a deliberately versioned new exercise.

This is **append-only-style, not immutable or tamper-proof**: a person with file write access could alter and recompute the whole unanchored chain or delete/truncate the final complete records. Local file writes and a filesystem crash are not guaranteed transactional. The claim of a human approver is not cryptographically authenticated and approval has no expiry in this simulation. Production needs authenticated RBAC and approver identity, protected append/retention storage, external hash anchoring or signatures, centralized logging, monitoring, recovery and reconciliation, policy versioning, expiry and least-privilege enforcement independent of operator input. Never use real secrets in this lab or put live identity data into its journal.

## Interview story (say only what you actually did)

> I built and personally exercised an offline identity lifecycle workflow modeling Microsoft Entra joiner, mover and leaver changes. I separated HR requests, approval and execution, used an allowlisted department-to-group policy and a dry-run with before-and-after snapshots. I tested unapproved and unauthorized execution, duplicate request IDs, stale changes, protected users, session revocation and simulated offboarding. The local hash-linked journal lets me replay the evidence. It's a simulator, not production Entra deployment; the next step is a verified test tenant and least-privilege Graph adapter with real authentication and reconciliation.

Review `build_plan`, `approve`, `apply`, `Journal.read` and the tests. Explain what you changed yourself, what an AI agent helped implement, and what you can demonstrate. This isn't evidence of production IAM work or professional certification.

## Verification

Run tests and compare the CLI output to expected results above. The included `TEST_RESULTS.txt` records the tested Python version and result of the unit and real-entry-point CLI tests on the cloud Linux environment. Mac and Windows runtime behavior and a real Entra tenant were not independently tested. This is pure standard-library Python and uses no fabricated tenant IDs or credentials.
