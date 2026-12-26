# SSTG Identity Lifecycle: Technical Validation Guide

**Scope:** Offline Microsoft Entra-style identity lifecycle simulation using synthetic directory records. No live Entra tenant, production credentials, employer data or actual Microsoft Graph calls. This guide documents control rationale and reproducible verification procedures for the accompanying runnable lab.

## The architecture

The [identity lifecycle architecture](../docs/SSTG_IDENTITY_LIFECYCLE_ARCHITECTURE.png) traces the request, authorization, execution, reconciliation and audit evidence.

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

## End-to-end validation sequence

1. Verify the initial synthetic directory and approved policy.
2. Execute a joiner after an independent approval; reconcile the expected managed groups.
3. Process a mover and compare before/after group membership. Replay the request to verify idempotency.
4. Process a leaver; verify disabled account, scoped membership removal and simulated session revocation.
5. Attempt execution with missing approval, stale plan or invalid input. Confirm no unauthorized mutation.
6. Validate the journal chain and compare resulting state with the expected evidence.

## Control design rationale

### Least privilege and role changes
Calculate the difference between current and desired managed entitlements. Remove access no longer justified, add approved replacement access, and retain common entitlements. Unmanaged or exceptional access requires review rather than blind deletion. Privileged groups require tighter controls.

### Dry-run and plan-bound authorization
A faulty identity, department, or event can cause a security incident. Preview exact changes before authorizing them. Verify current directory state and the approved plan again at execution; reject stale plans so approval cannot silently authorize changed operations. Denial or missing approval means no mutation.

### Microsoft Graph integration mapping
For assigned-membership security groups in an authorized separate test tenant:
- `POST /groups/{group-id}/members/$ref` adds a member.
- `DELETE /groups/{group-id}/members/{directory-object-id}/$ref` removes membership. Do **not** omit `/$ref`, because the directory object could be deleted when the caller has sufficient permissions.
- `PATCH /users/{id}` can set `accountEnabled` to `false`.
- Ordinary group membership operations use `GroupMember.ReadWrite.All`; role-assignable groups need additional authorization. Microsoft identifies `User.EnableDisableAccount.All` plus `User.Read.All` as the least-privileged permission combination for disabling accounts, with additional role requirements in sensitive cases.

These represent future integration mapping, not permissions granted or Graph requests performed in this lab. [Add group member](https://learn.microsoft.com/en-us/graph/api/group-post-members?view=graph-rest-1.0), [Remove group member](https://learn.microsoft.com/en-us/graph/api/group-delete-members?view=graph-rest-1.0), [Update user](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0).

### Offboarding controls and residual access
Disable the account, remove applicable access and revoke sign-in sessions. In a real environment, evaluate application assignments, licenses, SaaS provisioning, service accounts, data ownership, retention and policy. Blocking sign-in alone does not prove every application session has ended. Microsoft notes that session revocation can take a short time and does not revoke home-tenant sessions for external users. [Graph session revocation](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0).

### Partial failures and reconciliation
Preserve errors and correlation information, inspect current state before retrying, and reconcile only missing authorized changes. Check scopes, roles, object type and group eligibility on permission errors rather than simply expanding permissions. For `429`, respect `Retry-After`, use bounded retries, and log unresolved discrepancies. Verify the actual state before marking success. [Graph throttling guidance](https://learn.microsoft.com/en-us/graph/throttling).

## Fault-injection scenarios

| Exercise | Challenge | Evidence of correct behavior |
|---|---|---|
| Missing approval | Preview a joiner and attempt to execute without approval | Directory unchanged; rejection recorded |
| Privilege creep/replay | Move an employee to another role and repeat the identical event | Obsolete managed groups removed; approved groups added; second execution is a no-op or explicitly rejected as already applied |
| Invalid/conflicting input | Submit unknown employee, unmapped role or unauthorized privileged group | Reject or flag for reconciliation; no unauthorized access; clear error evidence |

Only verified behavior should be considered an implemented control; unsupported scenarios constitute future work.

## Integration requirements and remaining work

Production or live test-tenant operation requires authenticated operators and approvers, scoped Graph permissions, protected durable audit records, verified tenant policy, bounded retries and reconciliation of partial changes. The offline simulator is not evidence of these controls being active in a real tenant. Compare the custom simulation with [Entra Lifecycle Workflows](https://learn.microsoft.com/en-us/entra/id-governance/what-are-lifecycle-workflows), including applicable licensing requirements.
