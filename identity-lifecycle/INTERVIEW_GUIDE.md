# SSTG Identity Lifecycle Lab: Interview Field Guide

**Scope:** Offline Microsoft Entra-style identity lifecycle simulation using synthetic directory records. No live Entra tenant, production credentials, employer data or actual Microsoft Graph calls. This guide explains the design; show only controls and results actually verified in the accompanying runnable lab.

## The architecture

Open the accompanying **SSTG Identity Lifecycle Architecture** visual. Follow each step from left to right, then the verification and audit evidence.

1. A trusted HR or service request identifies the person and event: joiner, mover, or leaver.
2. Validate the request and existing directory state, map the job role to authorized access, and calculate the proposed changes without executing them (dry-run).
3. An independent human approver reviews the plan. No approval means no mutation. Revalidate the approved plan before execution to prevent stale approval.
4. An authorized operator applies approved changes to the simulated directory. Verify actual state against expected state and capture evidence.
5. Preserve an audit trail. A local lab's log is not an immutable production audit system.

## Joiner, mover, leaver

| Event | Starting point | Desired outcome |
|---|---|---|
| Joiner | No user account | Create authorized synthetic identity; grant only baseline and approved departmental access |
| Mover | Employee changes departments | Remove obsolete managed group memberships; retain common and add new authorized access |
| Leaver | Employment ends | Disable account and remove applicable managed memberships; preserve audit evidence |

Entra groups can control application access; administrative roles confer authority to administer the directory. They are different, and an ordinary departmental role must not automatically grant admin privileges.

## Seven-minute interview demonstration

1. **Problem:** Manual onboarding/offboarding can cause access delays, inconsistent provisioning and privilege creep.
2. **Diagram:** Explain the source event, validation, policy/role mapping, preview, approval, execution, verification and logging.
3. **Joiner:** Show an authorized identity receives only its mapped access.
4. **Mover:** Show old access removed and approved new access added, without duplicates on replay.
5. **Leaver:** Show disabled simulated identity and reduced access; explain why the record remains available for audit.
6. **Security:** Attempt execution without approval or with stale/invalid input. Verify no unauthorized mutation.
7. **Evidence:** Show real test output, before/after synthetic state and audit records. Explain what still requires a live, authorized test tenant.

### Thirty-second talking point

> I built and studied an offline identity lifecycle lab with AI assistance. It models joiner, mover, and leaver events, translates approved job roles into access, compares the proposed changes to existing state, previews them before execution, requires human approval and records outcomes. My focus is eliminating privilege creep and unsafe account changes, then validating the design before a controlled Microsoft Entra integration.

Update the wording after you can independently explain, reproduce, and modify the verified code. Never claim production deployment or SME status merely because a tool generated a demo.

## Five technical interview questions

### 1. How does the mover workflow enforce least privilege?
Calculate the difference between current and desired managed entitlements. Remove access no longer justified, add approved replacement access, and retain common entitlements. Unmanaged or exceptional access requires review rather than blind deletion. Privileged groups require tighter controls.

### 2. Why require dry-run and explicit approval?
A faulty identity, department, or event can cause a security incident. Preview exact changes before authorizing them. Verify current directory state and the approved plan again at execution; reject stale plans so approval cannot silently authorize changed operations. Denial or missing approval means no mutation.

### 3. How would this translate to Microsoft Graph?
For assigned-membership security groups in an authorized separate test tenant:
- `POST /groups/{group-id}/members/$ref` adds a member.
- `DELETE /groups/{group-id}/members/{directory-object-id}/$ref` removes membership. Do **not** omit `/$ref`, because the directory object could be deleted when the caller has sufficient permissions.
- `PATCH /users/{id}` can set `accountEnabled` to `false`.
- Ordinary group membership operations use `GroupMember.ReadWrite.All`; role-assignable groups need additional authorization. Microsoft identifies `User.EnableDisableAccount.All` plus `User.Read.All` as the least-privileged permission combination for disabling accounts, with additional role requirements in sensitive cases.

These represent future integration mapping, not permissions granted or Graph requests performed in this lab. [Add group member](https://learn.microsoft.com/en-us/graph/api/group-post-members?view=graph-rest-1.0), [Remove group member](https://learn.microsoft.com/en-us/graph/api/group-delete-members?view=graph-rest-1.0), [Update user](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0).

### 4. How do you prevent a terminated employee retaining access?
Disable the account, remove applicable access and revoke sign-in sessions. In a real environment, evaluate application assignments, licenses, SaaS provisioning, service accounts, data ownership, retention and policy. Blocking sign-in alone does not prove every application session has ended. Microsoft notes that session revocation can take a short time and does not revoke home-tenant sessions for external users. [Graph session revocation](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0).

### 5. How would you troubleshoot a partial execution or Graph failure?
Preserve errors and correlation information, inspect current state before retrying, and reconcile only missing authorized changes. Check scopes, roles, object type and group eligibility on permission errors rather than simply expanding permissions. For `429`, respect `Retry-After`, use bounded retries, and log unresolved discrepancies. Verify the actual state before marking success. [Graph throttling guidance](https://learn.microsoft.com/en-us/graph/throttling).

## Three hands-on fault exercises

| Exercise | Challenge | Evidence of correct behavior |
|---|---|---|
| Missing approval | Preview a joiner and attempt to execute without approval | Directory unchanged; rejection recorded |
| Privilege creep/replay | Move an employee to another role and repeat the identical event | Obsolete managed groups removed; approved groups added; second execution is a no-op or explicitly rejected as already applied |
| Invalid/conflicting input | Submit unknown employee, unmapped role or unauthorized privileged group | Reject or flag for reconciliation; no unauthorized access; clear error evidence |

If any exercise is not supported or tested by the implementation, treat that as a next enhancement rather than claiming a pass.

## Competency progression

- **Demo familiarity:** Follow a walkthrough and explain JML.
- **Hands-on competency:** Reproduce the workflow, explain each control, predict before/after state, edit a role mapping, write/fix a test and diagnose a failure without prompting.
- **Production IAM proficiency:** Operate a separate authorized test tenant with real Graph auth, scoped permissions, repeatable provisioning, error handling, monitoring, change control and verified rollback/reconciliation.
- **Subject-matter expertise:** Design policies, assess tradeoffs and complex exceptions, lead access reviews/incident troubleshooting, and defend decisions with production evidence.

### Your flexible 60-minute lesson

* 20 minutes: Walk through the architecture and terminology; explain how a role mapping differs from administrative authorization.
* 20 minutes: Run joiner, mover and leaver and inspect the state and evidence; practice one failure case.
* 20 minutes: Explain the workflow aloud and answer the five technical questions. Change one policy mapping or test and verify the effect.

Next: demonstrate the offline lab without notes, then extend to an authorized separate Entra test tenant. Compare custom implementation to [Entra Lifecycle Workflows](https://learn.microsoft.com/en-us/entra/id-governance/what-are-lifecycle-workflows), which have licensing requirements. No paid licensing or live account changes are necessary for this offline stage.
