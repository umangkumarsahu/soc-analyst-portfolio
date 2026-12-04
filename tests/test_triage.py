import io
import json
import unittest
from datetime import timedelta
from unittest.mock import patch

from triage.cli import load_events, main
from triage.engine import DetectionConfig, detect


class TriageTests(unittest.TestCase):
    def test_detects_five_failures_followed_by_success(self):
        lines = [
            f'{{"timestamp":"2026-01-15T10:0{i}:00Z","event_id":4625,'
            '"username":"demo.user","source_ip":"192.0.2.44"}'
            for i in range(1, 6)
        ]
        lines.append(
            '{"timestamp":"2026-01-15T10:06:00Z","event_id":4624,'
            '"username":"demo.user","source_ip":"192.0.2.44"}'
        )

        findings = detect(load_events(io.StringIO("\n".join(lines))))

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["failed_attempts"], 5)
        self.assertEqual(findings[0]["username"], "demo.user")

    def test_does_not_match_failures_for_different_accounts(self):
        rows = [
            '{"timestamp":"2026-01-15T10:0'
            f'{i}:00Z","event_id":4625,"username":"user{i}",'
            '"source_ip":"192.0.2.44"}'
            for i in range(1, 6)
        ]
        rows.append(
            '{"timestamp":"2026-01-15T10:06:00Z","event_id":4624,'
            '"username":"demo.user","source_ip":"192.0.2.44"}'
        )

        findings = detect(load_events(io.StringIO("\n".join(rows))))
        self.assertNotIn(
            "repeated_failures_then_success",
            {finding["alert"] for finding in findings},
        )

    def test_detects_multiple_account_failures_from_one_source(self):
        events = [
            f'{{"timestamp":"2026-01-15T10:0{i}:00Z","event_id":4625,'
            f'"username":"user{i}","source_ip":"192.0.2.44"}}'
            for i in range(1, 6)
        ]

        findings = detect(load_events(io.StringIO("\n".join(events))))

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["alert"], "failed_logons_across_multiple_accounts"
        )
        self.assertEqual(findings[0]["distinct_accounts"], 5)

    def test_failure_success_detection_is_scoped_to_device(self):
        lines = [
            f'{{"timestamp":"2026-01-15T10:0{i}:00Z","event_id":4625,'
            '"username":"demo.user","source_ip":"192.0.2.44",'
            '"device_name":"workstation-a"}'
            for i in range(1, 6)
        ]
        lines.append(
            '{"timestamp":"2026-01-15T10:06:00Z","event_id":4624,'
            '"username":"demo.user","source_ip":"192.0.2.44",'
            '"device_name":"workstation-b"}'
        )

        self.assertEqual(detect(load_events(io.StringIO("\n".join(lines)))), [])

    def test_config_rejects_invalid_thresholds(self):
        with self.assertRaisesRegex(ValueError, "window must be greater"):
            DetectionConfig(window=timedelta(0))
        with self.assertRaisesRegex(ValueError, "at least two"):
            DetectionConfig(minimum_spray_accounts=1)

    def test_failure_at_window_boundary_is_included(self):
        events = [
            '{"timestamp":"2026-01-15T10:00:00Z","event_id":4625,'
            '"username":"demo.user","source_ip":"192.0.2.44"}',
            '{"timestamp":"2026-01-15T10:01:00Z","event_id":4625,'
            '"username":"demo.user","source_ip":"192.0.2.44"}',
            '{"timestamp":"2026-01-15T10:02:00Z","event_id":4625,'
            '"username":"demo.user","source_ip":"192.0.2.44"}',
            '{"timestamp":"2026-01-15T10:03:00Z","event_id":4625,'
            '"username":"demo.user","source_ip":"192.0.2.44"}',
            '{"timestamp":"2026-01-15T10:04:00Z","event_id":4625,'
            '"username":"demo.user","source_ip":"192.0.2.44"}',
            '{"timestamp":"2026-01-15T10:10:00Z","event_id":4624,'
            '"username":"demo.user","source_ip":"192.0.2.44"}',
        ]

        findings = detect(load_events(io.StringIO("\n".join(events))))

        self.assertIn(
            "repeated_failures_then_success",
            {finding["alert"] for finding in findings},
        )

    def test_cli_reports_summary_and_tunable_thresholds(self):
        sample = (
            '{"timestamp":"2026-01-15T10:01:00Z","event_id":4625,'
            '"username":"demo.user","source_ip":"192.0.2.44"}\n'
        )
        output = io.StringIO()
        with patch("sys.stdin", io.StringIO(sample)), patch("sys.stdout", output):
            exit_code = main(
                ["-", "--window-minutes", "15", "--min-failures", "2"]
            )

        report = json.loads(output.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(report["summary"]["events_processed"], 1)
        self.assertEqual(report["summary"]["window_minutes"], 15)
        self.assertEqual(report["summary"]["minimum_failures"], 2)

    def test_cli_rejects_invalid_configuration_with_nonzero_exit(self):
        errors = io.StringIO()
        with patch("sys.stderr", errors):
            exit_code = main(["-", "--window-minutes", "0"])

        self.assertEqual(exit_code, 2)
        self.assertIn("window must be greater than zero", errors.getvalue())

    def test_rejects_timestamp_without_timezone(self):
        with self.assertRaisesRegex(ValueError, "must include a timezone"):
            load_events(
                io.StringIO(
                    '{"timestamp":"2026-01-15T10:01:00","event_id":4625,'
                    '"username":"demo.user","source_ip":"192.0.2.44"}'
                )
            )

    def test_reports_malformed_json_line_number(self):
        with self.assertRaisesRegex(ValueError, "line 2: invalid JSON"):
            load_events(
                io.StringIO(
                    '{"timestamp":"2026-01-15T10:01:00Z","event_id":4625,'
                    '"username":"demo.user","source_ip":"192.0.2.44"}\n'
                    "not-json\n"
                )
            )


if __name__ == "__main__":
    unittest.main()
