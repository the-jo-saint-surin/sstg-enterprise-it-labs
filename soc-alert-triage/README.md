# SOC Alert Triage Lab

![SOC event normalization and triage](../docs/SSTG_VISUAL_03_SOC_ALERT_TRIAGE.png)

Offline defensive portfolio simulation using normalized synthetic sign-in and endpoint logon events. No actual tenant, real identities, real log data, authentication, network calls, or automated incident response.

## Run

Python 3.10+ and the standard library only. From this folder:

```bash
python3 generate_fixtures.py
python3 -m unittest -v tests
python3 soc_triage.py --input fixtures/signins.json fixtures/endpoint.csv --config rules.json
```

The sample contains 11 input rows, 9 valid unique events, one duplicate, one invalid row warning, and four candidate alerts. The JSON report includes each evidence and contextual event ID. To write a report, append `--output report.json`.

## Design

Input validation -> source/event ID dedup and conflicting-ID quarantine -> UTC event-time sort -> configurable rules -> same-user endpoint context -> human review recommendations.

- **Failed-then-success:** at least three distinct sign-in failures strictly before a success within 15 minutes; reset the failure sequence on success.
- **Unfamiliar context:** successful sign-in outside an explicitly supplied location or device baseline; absence of a baseline or evidence is not treated as suspicious by itself.
- **Disabled account:** explicit event account state or configured disabled-account snapshot; validate against actual event-time directory evidence, especially for a successful access attempt.
- Endpoint context within the configured time window is corroboration to investigate, not proof that two events have the same cause. Alert status is needs_review, not confirmed compromise.

## Verification cases and detection limitations

The bundled fixture produces four alerts with evidence IDs, one malformed-row warning and one duplicate exclusion. Raising `failure_threshold` from 3 to 4 suppresses the corresponding failure-chain alert in the counterfactual fixture. Potential false positives include password typo/reset, VPN or travel, new managed devices, stale credentials, timestamp skew and identity join errors. A real SOC would use stable identities, event ingestion windows, approved log retention, access permissions and escalation procedures. No production detection rates or outcomes are claimed.

## Microsoft platform mapping (conceptual)

- [Entra SigninLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs): TimeGenerated, UserPrincipalName, ResultType (0 success, nonzero failure), IPAddress, DeviceDetail/LocationDetails.
- [Defender DeviceLogonEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicelogonevents-table): Timestamp, AccountName, DeviceName, ActionType; verify supported values and normalize explicitly.
- [Sentinel scheduled analytics rules](https://learn.microsoft.com/azure/sentinel/scheduled-rules-overview): KQL lookback and controlled alert/entity mapping/grouping.
- [SigninLogs sample queries](https://learn.microsoft.com/azure/azure-monitor/reference/queries/signinlogs).

Real platform integration, thresholds and response actions have not been tested. No credentials, private data or employer systems are needed.
