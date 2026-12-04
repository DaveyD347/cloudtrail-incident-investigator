# Analysis model and assumptions

## Input and execution boundary

The lab reads a local CloudTrail JSON object, a `Records` envelope, a JSON array, or JSON Lines. It never creates an AWS SDK client, starts a network connection, reads credentials, or queries an AWS account. The checked-in fixtures are fictional and use documentation-only IP ranges and clearly synthetic event IDs.

Run the analyzer only against telemetry you are authorized to handle. Keep original records unchanged; the output's evidence references point back to `eventID` values in those records (or stable `record-NNNN` positions when an ID is absent).

## Correlation logic

Records are grouped by `userIdentity.principalId`, then ARN or username as a fallback, and split into sessions when adjacent events are more than 24 hours apart. The analysis is deliberately transparent and deterministic:

| Behavior | Match rule | ATT&CK |
|---|---|---|
| Failed sign-in burst | At least 3 failed `ConsoleLogin` events from one source IP within 15 minutes | T1110.001 - Password Guessing |
| Valid account use after the burst | A successful `ConsoleLogin` from that IP within one hour of the last burst failure | T1078.004 - Cloud Accounts |
| Credential persistence | `CreateAccessKey`, `CreateLoginProfile`, or `CreateVirtualMFADevice` | T1098.001 - Additional Cloud Credentials |
| Permission/trust change | IAM policy attachment/update, policy version creation, or role trust update | T1098 - Account Manipulation |
| Account discovery | Selected IAM identity and authorization inventory APIs | T1087.004 - Cloud Account |
| Object data access | S3 `GetObject` data event | T1530 - Data from Cloud Storage Object |

An incident requires at least one configured pair of correlated behaviors. The incident window defaults to 24 hours and the authentication burst defaults to 3 failures within 15 minutes; CLI flags can adjust these values. The rules are teaching examples, not a production detection specification.

## Interpretation and limitations

- Each finding includes event references and a timeline, but a signal is not proof of compromise. Confirm event contents, principal context, expected change windows, and data-event coverage.
- `GetObject` records are data events and may be absent unless the source trail was configured to collect them. No `GetObject` finding does not mean no data was accessed.
- Identity grouping by principal ID may combine activity from the same principal; session boundaries are time-based, not a substitute for account, region, or resource context.
- This version intentionally does not infer geography, reputation, impossible travel, MFA state, policy impact, or the sensitivity/volume of data.
- The benign fixture contains normal sign-in and bucket listing plus two failed sign-ins, demonstrating that ordinary activity and a sub-threshold failure count do not independently create an incident.

## Evidence handling

`eventID` is preserved as the evidence reference whenever available. When it is missing, the analyzer assigns a local record-position reference. JSON reports retain full references; Markdown reports show them beside each behavior and timeline row. Keep the original file alongside the report for auditability.
