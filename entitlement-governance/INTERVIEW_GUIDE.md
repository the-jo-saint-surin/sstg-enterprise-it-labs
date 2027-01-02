# Interview rehearsal | Request, approve, provision, reconcile

## 45-second answer

“I built an offline IAM operations lab using fictional users, entitlements, and actors. I started with a timed access request, required a manager and independent app-owner decision, checked least privilege and conflicting duties, then simulated operator fulfillment and verification. I injected missing and extra membership to test desired-versus-observed reconciliation. A stale remediation plan was blocked, so the auditor generated a fresh plan and security approved it again. I also modeled an owner recertifying access as no longer needed, a time-based expiry, and an unresolved orphan that must be escalated. The 23 automated tests and 31 audit events give me repeatable evidence. This is a simulation, not a live SailPoint, Okta, or enterprise deployment.”

## Questions to practice aloud (cover answer before trying)

**1. Why both manager and app owner?** The manager validates business need; the resource owner validates the specific privilege. An independent operator verifies the approved request and execution. No approval is implied by the ticket itself.

**2. What is SoD?** A user should not be able to both submit and approve payment in this synthetic example. Check existing and proposed access before granting. Recheck at execution because concurrent entitlement changes may alter risk.

**3. Desired vs observed?** Desired represents current authorized grants; observed is what the modeled target reports. Missing can indicate failed provisioning, excess can indicate drift, stale access or unauthorized assignment. An unexpected identity must be verified in the authoritative system before assuming it's safe to remove.

**4. Why didn't you just run the first approved plan?** Approval belongs to a particular snapshot and exact action set, not an open-ended change. New drift invalidated the plan. Fresh evidence, revised actions and independent approval were needed.

**5. What happens when access expires?** The entitlement is no longer desired; the expiry service models removal and checks that access is no longer observed. In a real system, confirm effective access, indirect roles, sessions and any failed deprovisioning separately.

**6. What's an audit trail?** Who attempted what, when, which request/plan, decision and rationale, what was changed or blocked, and verification. The lab links event hashes; it does not prove the actor's identity or immutable storage.

**7. What if excess access belongs to someone not in inventory?** Do not silently delete an unknown external record. Validate identity mapping, ownership, service account and target system, preserve evidence, escalate, and document an authorized resolution.

**8. How would this map to an IGA/identity platform?** Catalog or access package, manager/resource-owner workflow, SoD control, assigned provisioning/deprovisioning through a supported connector, access review campaign, reconciliation, and ticket/audit evidence. Explain the concepts without claiming a product deployment or asserting particular APIs or license coverage.

## Five-minute demonstration

- 0:00–0:45: Show the catalog, role eligibility, request and two different authorization actors.
- 0:45–1:30: Show four blocked events and a successful grant with expiry.
- 1:30–2:30: Show drift, stale-plan refusal and the revised plan's verified outcome.
- 2:30–3:30: Show completed owner attestation, revocation and expiry.
- 3:30–4:30: Show final orphan escalation, audit hash and test suite.
- 4:30–5:00: State what is simulated and what you would validate on a real system.

## Practical exercise

Make a copy of `scenario.json`. Modify the manager approval digest to an incorrect string and run `python3 -B entitlement_governance.py --fixture your_copy.json`. Explain why the subsequent approved workflow cannot be trusted and inspect the BLOCKED attempts. Restore original fixture; try changing the approval actor, or shorten requested access after the request's digest has already been generated. Compare expected and actual results. Never perform this exercise on a work tenant.
