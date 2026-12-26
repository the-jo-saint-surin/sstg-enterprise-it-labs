# Endpoint Compliance and Health Audit

![Endpoint compliance evidence and outcomes](../docs/SSTG_VISUAL_02_ENDPOINT_COMPLIANCE.png)

Read-only offline Python portfolio lab evaluating **synthetic** Windows/macOS inventory against an explicit, editable illustrative policy. Separates noncompliance from unknown data and recommends human-reviewed next steps. Standard library only; no credentials or installations.

## Run

```bash
python3 -m unittest -v
python3 endpoint_audit.py --input sample.json --as-of 2026-12-26T12:00:00Z --format text
python3 endpoint_audit.py --input sample.json --as-of 2026-12-26T12:00:00Z --format json
```

Exit codes: 0 = all compliant; 1 = noncompliant or unknown (report produced); 2 = invalid/unreadable input. The fixture intentionally returns 1.

## Architecture

Synthetic inventory + policy -> input validation -> five independent checks (OS, encryption, enrollment, check-in age, patch evidence) -> aggregate status -> text/JSON evidence and recommendations.

A known FAIL overrides UNKNOWN at device level, but unknown evidence is preserved. Numeric OS versions are compared component by component; timestamp reference is fixed for reproducibility. Timezone-less, future and missing timestamps are unknown. Malformed policy, empty inventory and duplicate identifiers are rejected.

## Demonstration

| Device | Result | Reason |
|---|---|---|
| win-001 | COMPLIANT | All checks pass |
| mac-001 | NONCOMPLIANT | Encryption off, OS below policy, patch pending |
| win-002 | NONCOMPLIANT | Check-in 96 hours old |
| mac-002 | UNKNOWN | Insufficient or malformed evidence |
| win-003 | NONCOMPLIANT | Unenrolled, overdue patches; future check-in unknown |

Expected: 5 total, 1 compliant, 3 noncompliant, 1 unknown. Inspect output and tests. Change a policy requirement and rerun to show a transparent difference. The fixture baseline is illustrative, not vendor recommendations or a real security guarantee.

## Enterprise mapping (not connected)

- [Microsoft Graph managedDevice](https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0): OS, version, last sync, encryption and enrollment evidence. The synthetic enrolled field is a normalized decision, not a direct field mapping.
- [Intune Windows compliance](https://learn.microsoft.com/en-us/intune/device-security/compliance/ref-windows-settings) and [macOS compliance](https://learn.microsoft.com/en-us/intune/device-security/compliance/ref-macos-settings): native compliance status is not equivalent to this audit.
- [Jamf Pro inventory changes](https://developer.jamf.com/jamf-pro/v11.14.0/changelog/11300-additions): distinguish lastContact and lastCheckIn, verify normalized fields before integration.
- Patch evidence is simulated and requires an authoritative source in real use. Do not infer patch compliance from OS alone or collect recovery keys.

## Validation rationale and operational limitations

Missing evidence is not treated as a pass. Numeric version comparison and a fixed as-of timestamp make the audit reproducible. Stale check-in and absent evidence have explicit test coverage. Findings can inform authorized remediation tickets; production use would require verified inventory identity, access scoping, approved baselines, data minimization and monitoring.

No employer/client data, credentials, network calls, actual policy changes or remediation. A compliant synthetic record is not a real device security assessment.
