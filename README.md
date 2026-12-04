# CloudTrail Incident Investigator

A small, local-first AWS CloudTrail investigation lab. It uses fictional synthetic records to demonstrate event correlation, incident timelines, evidence references, MITRE ATT&CK mapping, and false-positive checks.

**No AWS credentials or account access are required.** The analyzer only reads the file you pass to it; it does not connect to AWS or make network requests.

## Quick start

Requires Python 3.10 or later. No runtime dependencies.

```powershell
python -m pip install .
python -m cloudtrail_lab analyze data/synthetic_incident.json
python -m cloudtrail_lab analyze data/synthetic_incident.json --format json --output incident.json
python -m cloudtrail_lab analyze data/benign_activity.json
```

Or run from a source checkout without installing:

```powershell
$env:PYTHONPATH = "src"
python -m cloudtrail_lab analyze data/synthetic_incident.json
```

The synthetic incident demonstrates repeated failed console sign-ins followed by a successful sign-in, access-key creation, an IAM permission change, identity discovery, and S3 object access. The benign comparison contains routine sign-in and bucket-list activity plus two failed sign-ins; it should produce no incident.

## What the report contains

- A readable, time-ordered sequence of correlated activity.
- Findings mapped to MITRE ATT&CK technique IDs and tactics.
- Evidence references using original CloudTrail `eventID` values.
- A concise explanation of why each behavior matched.
- Analyst caveats about data coverage and interpretation.

Input supports a standard CloudTrail `Records` object, a JSON array, an individual event object, or JSON Lines. Useful options:

```text
python -m cloudtrail_lab analyze INPUT [--format markdown|json] [--output PATH]
                                       [--failure-threshold N]
                                       [--failure-window-minutes N]
                                       [--correlation-hours N]
```

## Development

```powershell
python -m pip install .
python -m unittest discover -s tests -v
```

GitHub Actions runs the unit suite and both fixture smoke checks on pushes and pull requests. The analysis rules and known limitations are documented in [docs/analysis-model.md](docs/analysis-model.md).

## Safety and scope

This is an educational defensive analysis tool, not an AWS integration or a complete incident response product. Sample identities, account numbers, resources, events, and IP addresses are fictional. No live-account collection or remediation is implemented.
