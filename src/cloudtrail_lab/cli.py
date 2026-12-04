from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from .analyzer import analyze, load_events


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# CloudTrail incident investigation",
        "",
        f"- **Input:** `{report['input_file']}`",
        f"- **Events analyzed:** {report['events_analyzed']}",
        f"- **Incidents:** {len(report['incidents'])}",
        "- **Data scope:** local input only; no AWS account access",
        "",
    ]
    if not report["incidents"]:
        lines.extend(["## Result", "", "No incident met the configured correlation criteria.", ""])

    for incident in report["incidents"]:
        lines.extend(
            [
                f"## {incident['incident_id']} - {incident['actor']}",
                "",
                f"{incident['summary']}",
                "",
                f"**Window:** {incident['window_start']} to {incident['window_end']}",
                "",
                "### Findings",
                "",
                "| Behavior | MITRE ATT&CK | Tactic | Confidence | Why it matched | Evidence references |",
                "|---|---|---|---|---|---|",
            ]
        )
        for finding in incident["findings"]:
            technique = finding["attack"]
            references = ", ".join(f"`{ref}`" for ref in finding["evidence_refs"])
            lines.append(
                f"| {finding['title']} | {technique['id']} {technique['name']} "
                f"| {technique['tactic']} | {finding['confidence']} "
                f"| {finding['explanation']} | {references} |"
            )
        lines.extend(
            [
                "",
                "### Timeline",
                "",
                "| UTC time | Event | Source | Source IP | Correlated behavior | Evidence reference |",
                "|---|---|---|---|---|---|",
            ]
        )
        for entry in incident["timeline"]:
            lines.append(
                f"| {entry['time']} | `{entry['event_name']}` | `{entry['event_source']}` "
                f"| `{entry['source_ip']}` | {', '.join(entry['stages'])} "
                f"| `{entry['evidence_ref']}` |"
            )
        lines.append("")

    lines.extend(["## Analyst notes", ""])
    lines.extend(f"- {note}" for note in report["notes"])
    lines.extend(
        [
            "- Validate each event reference against the original CloudTrail record before taking action.",
            "- Absence of a finding is not evidence that an account is safe; coverage depends on the supplied events.",
            "",
        ]
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudtrail-lab",
        description="Correlate synthetic or explicitly supplied CloudTrail JSON locally.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze_parser = subparsers.add_parser("analyze", help="analyze a CloudTrail JSON or JSONL file")
    analyze_parser.add_argument("input", type=Path, help="path to local CloudTrail input")
    analyze_parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    analyze_parser.add_argument("--output", type=Path, help="write the report to this path")
    analyze_parser.add_argument("--failure-threshold", type=int, default=3)
    analyze_parser.add_argument("--failure-window-minutes", type=int, default=15)
    analyze_parser.add_argument("--correlation-hours", type=int, default=24)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        records = load_events(args.input)
        report = analyze(
            records,
            source_name=str(args.input),
            failure_threshold=args.failure_threshold,
            failure_window_minutes=args.failure_window_minutes,
            correlation_hours=args.correlation_hours,
        )
        rendered = (
            json.dumps(report, indent=2, sort_keys=True)
            if args.format == "json"
            else render_markdown(report)
        )
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        else:
            sys.stdout.write(rendered + "\n")
    except (OSError, ValueError) as error:
        parser.exit(2, f"{parser.prog}: error: {error}\n")
    return 0
