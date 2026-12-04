import io
import unittest

from triage.cli import find_suspicious_sequences, load_events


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

        findings = find_suspicious_sequences(load_events(io.StringIO("\n".join(lines))))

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

        self.assertEqual(
            find_suspicious_sequences(load_events(io.StringIO("\n".join(rows)))),
            [],
        )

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
