import json
from pathlib import Path
import tempfile
import unittest

from cloudtrail_lab.analyzer import analyze, load_events
from cloudtrail_lab.cli import render_markdown


ROOT = Path(__file__).resolve().parents[1]


class AnalyzerTests(unittest.TestCase):
    def test_jsonl_input_is_loaded_as_individual_records(self):
        events = [
            {"eventTime": "2026-03-12T10:00:00Z", "eventName": "ConsoleLogin"},
            {"eventTime": "2026-03-12T10:01:00Z", "eventName": "ListUsers"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(
                "\n".join(json.dumps(event) for event in events) + "\n",
                encoding="utf-8",
            )
            records = load_events(path)

        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["eventName"], "ConsoleLogin")

    def test_synthetic_incident_correlates_attack_chain_and_preserves_evidence(self):
        records = load_events(ROOT / "data" / "synthetic_incident.json")
        report = analyze(records, source_name="synthetic_incident.json")

        self.assertEqual(len(report["incidents"]), 1)
        incident = report["incidents"][0]
        stages = {finding["stage"] for finding in incident["findings"]}
        self.assertEqual(
            stages,
            {
                "failed_login_burst",
                "successful_login",
                "credential_persistence",
                "privilege_change",
                "account_discovery",
                "data_access",
            },
        )
        refs = {entry["evidence_ref"] for entry in incident["timeline"]}
        self.assertIn("synthetic-fail-001", refs)
        self.assertIn("synthetic-success-001", refs)
        self.assertIn("synthetic-key-001", refs)
        self.assertIn("synthetic-data-001", refs)
        self.assertIn("T1530", {f["attack"]["id"] for f in incident["findings"]})

    def test_benign_comparison_has_no_incident(self):
        records = load_events(ROOT / "data" / "benign_activity.json")
        report = analyze(records, source_name="benign_activity.json")

        self.assertEqual(report["incidents"], [])
        self.assertIn("No incident met", render_markdown(report))

    def test_failed_logins_below_threshold_do_not_alert(self):
        records = load_events(ROOT / "data" / "benign_activity.json")
        records = [record for record in records if record["eventName"] == "ConsoleLogin"]
        report = analyze(records, source_name="two-failures.json")

        self.assertEqual(report["incidents"], [])

    def test_invalid_timezone_is_reported(self):
        with self.assertRaisesRegex(ValueError, "must include a timezone"):
            analyze(
                [{"eventTime": "2026-03-12T10:00:00", "userIdentity": {"arn": "example"}}],
                source_name="invalid.json",
            )

    def test_failure_threshold_must_be_at_least_two(self):
        with self.assertRaisesRegex(ValueError, "at least 2"):
            analyze([], source_name="empty.json", failure_threshold=1)


if __name__ == "__main__":
    unittest.main()
