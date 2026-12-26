# SSTG | SSO and MFA access troubleshooting

![SSO and MFA diagnostic workflow](../docs/SSTG_VISUAL_05_SSO_MFA_TROUBLESHOOTING.png)

Offline Python simulation for identity and access incident triage. All users, apps, timestamps, errors and records are synthetic. No live identity tenant, employer system, real tokens, credentials or changes. The CLI sorts normalized observations into support categories and recommends next checks, owners and closure criteria; it does not establish a definitive root cause or perform remediation.

## Run and verify

```sh
python -B generate_fixtures.py  # only if you need to recreate bundled synthetic fixtures
python -B sso_triage.py --tickets fixtures/tickets.json --logs fixtures/logs.json --output report.json
python -B -m unittest discover -v
```

Requires Python 3.10+; no third-party packages. Expected CLI exit code 0, 14 processed tickets, one malformed-log warning. T01 authentication, T02 authorization, T03 policy, T04 authentication, T05–T07 federation, T08 provisioning, T09 service_outage, T10 access_verified, T11 insufficient_evidence, T12 authentication, T13 multiple_or_conflicting_signals, T14 insufficient_evidence (high priority). Compare with `expected_report.json`. File-based execution verified, fixture output exactly matched expected JSON, and 16 unit/CLI tests passed locally on Python 3.12.

## Architecture and decision diagram

```mermaid
flowchart TD
 A["Ticket: user, app, correlation ID, scope"] --> B["Match normalized evidence"]
 B --> C{"Compatible evidence?"}
 C -->|"None"| D["Collect fresh evidence; no guess"]
 C -->|"Conflicting"| E["IAM lead; reconcile chronology"]
 C -->|"Explicit blocker"| F{"Identify failing layer"}
 F --> G["Sign-in / MFA: authentication"]
 F --> H["Missing assignment: authorization"]
 F --> I["Conditional Access: policy / endpoint"]
 F --> J["SAML / OIDC: federation"]
 F --> K["Target account job: provisioning"]
 F --> L["Confirmed health + scope: incident"]
 C -->|"Resource test succeeds"| M["Verify intended resource"]
 D --> N["Document evidence and next action"]
 E --> N
 G --> N
 H --> N
 I --> N
 J --> N
 K --> N
 L --> N
 M --> N
```

Ticket schema: ID, user, app, correlation ID, protocol, symptom, affected count. Log schema: ID, user, app, correlation ID, source, explicit observation, detail; timestamps are supplemental synthetic context. Exact duplicates collapse; conflicting event IDs are excluded, wrong user/app/correlation cannot become evidence, and incorrect sources or protocols are ignored. High impact (5+ affected or verified outage) escalates priority but does not prove an outage. In a real environment, correlate event time and stable IDs across services, verify service correlation IDs actually refer to the same activity, access log views using least privilege and retain only authorized evidence. This ruleset assumes evidence pre-normalized by an analyst; it does not parse authentic Entra logs or tokens, or establish causality from timestamps.

## Diagnostic concepts and control boundaries

- **Authentication** establishes identity (password/MFA); **authorization** decides permitted resource or role; **provisioning** creates or updates the target account or entitlement. Successful IdP sign-in does not establish successful application authorization or provisioning.
- **SAML** exchanges signed XML assertions between IdP and service provider. Support teams review approved entity identifiers, ACS/reply URL, trust metadata and validity.
- **OIDC** adds authentication to OAuth 2.0 authorization; compare approved issuer, client/audience and redirect configuration, not raw user tokens.
- AADSTS50105 means the user lacks a qualifying assignment when assignment is required. Verify owner-approved group/direct assignment rather than granting broad access.
- Conditional Access denial indicates evaluated policy conditions; do not weaken or bypass controls. MFA registration and completing a challenge are distinct; verify identity through approved recovery procedures and never request OTPs or passwords.
- Provisioning and SSO are distinct. Review provisioning records, expected scope and target identity.
- For a verified outage, link a parent incident and communicate impact. Confirm representative restoration instead of bulk access changes.

## Scenario validation and acceptance criteria

The 14-case fixture specifies expected blocker category, evidence ID, escalation owner and closure verification. Run the 16 unit and CLI tests and compare the generated output to the expected report. Cases T02 and T08 distinguish authorization from provisioning; T03 and T04 distinguish policy denial from MFA registration; T05 and T07 cover SAML/OIDC configuration. T11, T13 and T14 cover missing or conflicting evidence and unconfirmed outages; T10 verifies resource access.

The expected behavior excludes unsupported access grants, MFA exemptions, policy weakening, credential collection, unverified outage claims and closure based solely on IdP sign-in. This AI-assisted simulation uses synthetic records and does not represent a production deployment.

## Official references

- [Authentication versus authorization](https://learn.microsoft.com/azure/active-directory/develop/authentication-vs-authorization)
- [Microsoft OIDC](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc)
- [SAML troubleshooting](https://learn.microsoft.com/entra/identity/enterprise-apps/troubleshoot-saml-based-sso)
- [AADSTS50105](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/app-integration/error-code-aadsts50105-user-not-assigned-role)
- [Conditional Access troubleshooting](https://learn.microsoft.com/entra/identity/conditional-access/troubleshoot-conditional-access)
- [MFA authentication details](https://learn.microsoft.com/entra/identity/authentication/howto-mfa-reporting)
- [Provisioning logs](https://learn.microsoft.com/entra/identity/monitoring-health/concept-provisioning-logs)
- [Sign-in troubleshooting](https://learn.microsoft.com/entra/identity/monitoring-health/howto-troubleshoot-sign-in-errors)
