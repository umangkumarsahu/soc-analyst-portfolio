"""Triage synthetic Windows logon events from a JSON Lines file."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TextIO

WINDOW = timedelta(minutes=10)
FAILURE_THRESHOLD = 5


@dataclass(frozen=True)
class LogonEvent:
    event_id: int
    timestamp: datetime
    username: str
    source_ip: str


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

    return LogonEvent(event_id, timestamp, username, source_ip)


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


def find_suspicious_sequences(events: list[LogonEvent]) -> list[dict[str, object]]:
    grouped: dict[tuple[str, str], list[LogonEvent]] = defaultdict(list)
    for event in events:
        if event.event_id in (4624, 4625):
            grouped[(event.username, event.source_ip)].append(event)

    findings = []
    for (username, source_ip), account_events in sorted(grouped.items()):
        account_events.sort(key=lambda event: event.timestamp)
        failures: list[LogonEvent] = []
        for event in account_events:
            if event.event_id == 4625:
                failures.append(event)
                continue
            if event.event_id != 4624:
                continue

            recent_failures = [
                failure
                for failure in failures
                if timedelta(0) <= event.timestamp - failure.timestamp <= WINDOW
            ]
            if len(recent_failures) >= FAILURE_THRESHOLD:
                findings.append(
                    {
                        "alert": "repeated_failures_then_success",
                        "failed_attempts": len(recent_failures),
                        "first_failure": recent_failures[0].timestamp.isoformat(),
                        "last_failure": recent_failures[-1].timestamp.isoformat(),
                        "source_ip": source_ip,
                        "success_time": event.timestamp.isoformat(),
                        "username": username,
                    }
                )
            failures = [
                failure
                for failure in failures
                if event.timestamp - failure.timestamp <= WINDOW
            ]

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Find repeated Windows logon failures followed by success."
    )
    parser.add_argument(
        "input",
        type=Path,
        help="JSON Lines event file (use '-' to read from standard input)",
    )
    args = parser.parse_args(argv)

    try:
        if str(args.input) == "-":
            events = load_events(sys.stdin)
        else:
            with args.input.open(encoding="utf-8") as stream:
                events = load_events(stream)
        report = {"findings": find_suspicious_sequences(events)}
    except (OSError, ValueError) as exc:
        print(f"triage: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
