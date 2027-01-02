# SSTG Enterprise IT Labs
**Identity • Endpoint Management • Security Operations**

[![SSTG offline lab CI](https://github.com/the-jo-saint-surin/sstg-enterprise-it-labs/actions/workflows/sstg-offline-ci.yml/badge.svg?branch=main)](https://github.com/the-jo-saint-surin/sstg-enterprise-it-labs/actions/workflows/sstg-offline-ci.yml)

A reproducible, AI-assisted engineering portfolio for enterprise IT operations and identity security. These are runnable offline simulations with synthetic data, designed to show the workflow, reasoning, and evidence behind enterprise operations. They are not production deployments, vendor certifications, or claims of live Microsoft tenant experience.

## Projects

| Project | Skill demonstrated | Verified example |
|---|---|---|
| [01 Identity Lifecycle](identity-lifecycle/) | Joiner/mover/leaver, role-to-access mapping, human approval, least privilege, audit evidence | 13 automated tests pass, including full CLI and failed approval/execution scenarios |
| [02 Endpoint Health Audit](endpoint-health-audit/) | Windows/macOS inventory, device posture, stale data, explicit policy and reporting | 12 tests pass; 5 synthetic devices: 1 compliant, 3 noncompliant, 1 unknown |
| [03 SOC Alert Triage](soc-alert-triage/) | Event normalization, deduplication, configurable detections, evidence and triage | 12 tests pass; 11 synthetic events, 9 valid, 4 reviewable alerts |
| [04 Identity Governance & Access Review](identity-governance-review/) | Review campaigns, attestation, separation of duties, safe remediation planning | 17 tests pass; 11 assignments reviewed, 4 proposed removals, 5 escalations, no writes |
| [05 SSO & MFA Troubleshooting](sso-mfa-troubleshooting/) | Correlation, authentication/authorization, SAML/OIDC, MFA, provisioning, escalation | 16 tests pass; 14 synthetic tickets processed, 1 malformed-log warning |
| [06 Access Request Fulfillment & Governance](entitlement-governance/) | Two-stage approval, time-bound grants, SoD, reconciliation and recertification | 23 tests; 31 synthetic attempts (23 applied, 7 blocked, 1 replay); one unresolved orphan correctly escalated |

## How the labs connect

```mermaid
flowchart LR
    A["HR lifecycle request"] --> B["Plan, approve, verify identity access"]
    B --> C["Synthetic directory"]
    D["Synthetic device inventory"] --> E["Policy evaluation and health evidence"]
    F["Normalized sign-in and endpoint events"] --> G["Detection, context and analyst triage"]
    C --> H["Identity decisions"]
    E --> H
    G --> H
```

The labs are independent local demos, not a wired integration. The governance, SSO troubleshooting and entitlement fulfillment projects extend these concepts with periodic reviews, access diagnosis, independent approval, reconciliation and recertification. The diagram shows how identity, endpoint posture and investigation evidence can complement one another in an enterprise. No customer or employer data is used.

## Visual lab walkthroughs

Five original technical diagrams and the sixth lab’s workflow diagram summarize controls, evidence and reproducible results. Select a project to inspect its visual:

- [Identity lifecycle and controlled change](docs/SSTG_VISUAL_01_IDENTITY_LIFECYCLE.png)
- [Endpoint posture and compliance](docs/SSTG_VISUAL_02_ENDPOINT_COMPLIANCE.png)
- [SOC event triage](docs/SSTG_VISUAL_03_SOC_ALERT_TRIAGE.png)
- [Identity governance and recertification](docs/SSTG_VISUAL_04_IDENTITY_GOVERNANCE.png)
- [SSO and MFA troubleshooting](docs/SSTG_VISUAL_05_SSO_MFA_TROUBLESHOOTING.png)
- [Access request fulfillment and entitlement governance](entitlement-governance/README.md#workflow)

## Live lab case study

[Verified Entra MFA enrollment and OAuth callback troubleshooting](docs/case-studies/SSTG_LIVE_MFA_TROUBLESHOOTING.md). MFA registration was verified in an isolated lab tenant; live Microsoft Graph query validation remains pending.

## Identity lifecycle architecture

![Identity lifecycle simulation](docs/SSTG_IDENTITY_LIFECYCLE_ARCHITECTURE.png)

## Reproduce the evidence

Python 3.10+; no third-party packages or credentials. From the repository root:

```bash
python3 run_all_tests.py
```

The runner executes all six test suites from their own folders. Individual READMEs contain demo commands, inputs, planned platform mappings, limitations, and validation procedures. Expected fixture outputs are included for endpoint, SOC, access review, SSO/MFA and entitlement governance labs; the identity lifecycle implements a reproducible local journal. All test cases were rerun on Python 3.12 in Linux; Mac/Windows and live platform integration have not been independently tested.

## Automated verification

Six projects have 93 core tests and 11 CI verification tests: **104 tests passed locally on Python 3.12**. The [hosted CI workflow](https://github.com/the-jo-saint-surin/sstg-enterprise-it-labs/actions/workflows/sstg-offline-ci.yml) runs all six lab suites and verifier checks on Python 3.10, 3.12 and 3.13. The badge reports the latest workflow status; inspect the run for the corresponding commit. The workflow uses read-only repository permissions, pinned actions and no live credentials. See [CI commands and boundaries](ci/README.md). This validates synthetic offline behavior, not production systems or a live identity integration.

## Engineering validation and scope

- Each module documents its system boundary, input fixture, control logic and expected output.
- Positive and negative test cases exercise access policy, approval, evidence quality and safe failure behavior.
- Platform mappings describe potential authorized integrations, not completed deployments.
- Proposed extensions require independent test-tenant validation and reconciliation.

Development used AI assistance. The source, tests and documented boundaries are included for independent reproducibility. This repository does not claim an employer deployment, production security assurance, vendor certification or completed live integration.

## Safety and privacy

All identities, devices, policy thresholds, and events are illustrative synthetic records. Only approved test environments should be used for future live integration; no secrets, employer configurations, Recovery Keys, tokens, real client records or production logs should be committed.
