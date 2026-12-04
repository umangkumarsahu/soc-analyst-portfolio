"""Triage synthetic Windows logon events from a JSON Lines file."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TextIO

from triage.engine import DetectionConfig, detect


@dataclass(frozen=True)
class LogonEvent:
    event_id: int
    timestamp: datetime
    username: str
    source_ip: str
    device_name: str | None = None


def parse_event(value: object, line_number: int) -> LogonEvent:
    if not isinstance(value, dict):
        raise ValueError(f"line {line_number}: expected a JSON object")

    required = ("timestamp", "event_id", "username", "source_ip")
    missing = [field for field in required if field not in value]
    if missing:
        raise ValueError(
            f"line {line_number}: missing required field(s): {', '.join(missing)}"
        )

    try:
        event_id = int(value["event_id"])
    except (TypeError, ValueError) as exc:
        raise ValueError(f"line {line_number}: event_id must be an integer") from exc

    timestamp_text = value["timestamp"]
    if not isinstance(timestamp_text, str):
        raise ValueError(f"line {line_number}: timestamp must be a string")
    try:
        timestamp = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"line {line_number}: timestamp must be ISO 8601") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError(f"line {line_number}: timestamp must include a timezone")

    username = value["username"]
    source_ip = value["source_ip"]
    if not isinstance(username, str) or not username.strip():
        raise ValueError(f"line {line_number}: username must be a non-empty string")
    if not isinstance(source_ip, str) or not source_ip.strip():
        raise ValueError(f"line {line_number}: source_ip must be a non-empty string")

    device_name = value.get("device_name")
    if device_name is not None and (
        not isinstance(device_name, str) or not device_name.strip()
    ):
        raise ValueError(
            f"line {line_number}: device_name must be a non-empty string when present"
        )

    return LogonEvent(event_id, timestamp, username, source_ip, device_name)


def load_events(stream: TextIO) -> list[LogonEvent]:
    events = []
    for line_number, line in enumerate(stream, start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_number}: invalid JSON: {exc.msg}") from exc
        events.append(parse_event(value, line_number))
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Find repeated Windows logon failures followed by success."
    )
    parser.add_argument(
        "input",
        type=Path,
        help="JSON Lines event file (use '-' to read from standard input)",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=10,
        help="correlation window in minutes (default: 10)",
    )
    parser.add_argument(
        "--min-failures",
        type=int,
        default=5,
        help="minimum failures before a success alert (default: 5)",
    )
    parser.add_argument(
        "--min-spray-accounts",
        type=int,
        default=5,
        help="minimum distinct accounts for a spray alert (default: 5)",
    )
    args = parser.parse_args(argv)

    try:
        config = DetectionConfig(
            window=timedelta(minutes=args.window_minutes),
            minimum_failures=args.min_failures,
            minimum_spray_accounts=args.min_spray_accounts,
        )
        if str(args.input) == "-":
            events = load_events(sys.stdin)
        else:
            with args.input.open(encoding="utf-8") as stream:
                events = load_events(stream)
        findings = detect(events, config)
        by_alert: dict[str, int] = {}
        for finding in findings:
            alert = str(finding["alert"])
            by_alert[alert] = by_alert.get(alert, 0) + 1
        report = {
            "summary": {
                "events_processed": len(events),
                "findings_total": len(findings),
                "findings_by_alert": by_alert,
                "window_minutes": args.window_minutes,
                "minimum_failures": args.min_failures,
                "minimum_spray_accounts": args.min_spray_accounts,
            },
            "findings": findings,
        }
    except (OSError, ValueError) as exc:
        print(f"triage: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
