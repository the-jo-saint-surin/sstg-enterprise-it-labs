# SSTG | Live IAM troubleshooting: MFA enrollment and OAuth callback

**Environment:** isolated personal Microsoft Entra test tenant; synthetic identities only.  
**Date:** 29 December 2026 (US Eastern).  
**Outcome:** MFA enrollment verified in Entra; live Microsoft Graph reads not yet validated. This is a lab case study, not a production incident.

## Situation

A dedicated, non-admin operator needed to authenticate to a single-tenant public-client application. The intended Graph operation was read-only: check two synthetic identities and four lab security groups. Initial access attempts encountered both an account-selection issue and a failed remote-browser handoff. The MFA registration page then returned an administrator-contact error.

## Investigation and response

| Layer | Observed evidence | Decision |
|---|---|---|
| Identity | Personal account was not accepted for the organization; lab operator was enabled | Use the dedicated organizational account; do not elevate the operator |
| Authentication policy | Microsoft Authenticator was enabled for all users in the lab tenant | Do not disable MFA or relax tenant-wide security; investigate the individual registration/session |
| Registration | Operator enrolled directly through Microsoft Authenticator on a personal phone | Verify the method in Entra rather than assume sign-in proves enrollment |
| Verification | Entra showed a usable Authenticator method and default notification method for the operator | Mark MFA registration as verified; preserve the method |
| Application authorization | Dedicated OAuth flow requested only `User.ReadBasic.All` and `GroupMember.Read.All` (delegated scope) | Validate the exact operator, tenant, client, issuer, and scopes before any directory query |
| Callback | The automated browser could not observe the localhost callback; application did not produce a validated Graph report | Stop the incomplete run instead of bypassing a browser access restriction or claiming success |

```mermaid
flowchart TD
    A[Lab operator selects organizational identity] --> B[Microsoft sign-in]
    B --> C{MFA method registered?}
    C -- No --> D[Register Authenticator on personal device]
    D --> E[Verify usable method in Entra admin center]
    C -- Yes --> E
    E --> F[Read-only OAuth authorization]
    F --> G{Local callback and token validation succeed?}
    G -- No --> H[Stop: no verified Graph calls]
    G -- Yes --> I[Check two synthetic users and four lab groups]
    I --> J[Sanitized report and expected-vs-actual review]
```

## Acceptance criteria

- [x] Non-admin lab operator identity enabled; separate from tenant administrator.
- [x] Authenticator is permitted by existing tenant policy.
- [x] Authenticator shown as usable and default notification method in the operator's Entra profile.
- [x] Private adapter allowlist contains eight exact read-only requests; no directory-write or app-only permissions requested.
- [ ] Application OAuth callback returns successfully and application verifies operator, tenant, client, issuer and scopes.
- [ ] Eight allowlisted Graph operations return valid results; compare results to expected groups and memberships.
- [ ] Produce a sanitized live evidence report only after validated API success.

## Independent reproducibility check

On the same date, the existing synthetic portfolio was re-tested locally. All five suites passed (70), as did the CI verification tests (11), private read-only adapter mock tests (21), and IAM capstone tests (13): **115 automated tests passed**. The capstone local SQLite reporting checks also passed **6/6**, including account-disable and access-review safety checks. These are local synthetic validation results; they are not evidence of live Graph, native Power BI, or native Kusto execution.

## Engineering lessons

1. Registration, authentication and API authorization are separate gates. A successful password or MFA enrollment alone does not prove a successful OAuth token exchange.
2. An error message is a hypothesis, not a finding. Check tenant policy and individual identity state before changing security settings.
3. A delegated permission is not a guarantee of resource-level containment. This application additionally enforces a fixed synthetic-object request allowlist, but the service grant is broader than that local boundary.
4. An inconclusive or blocked test is a valid result. Record the exact gate and next verification; do not bypass browser security, request broader scopes, or claim production experience.

## Next controlled validation

Use the registered operator in the approved desktop/interactive environment and complete the standard OAuth callback without changing MFA. Confirm the application reports scope and identity validation, run the eight authorized requests, compare the synthetic memberships to the tenant, and retain only redacted evidence. No employer resources, paid services, public tenant identifiers, access tokens, passwords, or authentication secrets are included.
