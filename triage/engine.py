"""Small, deterministic detections for the offline SOC lab."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from triage.cli import LogonEvent


@dataclass(frozen=True)
class DetectionConfig:
    window: timedelta = timedelta(minutes=10)
    minimum_failures: int = 5
    minimum_spray_accounts: int = 5

    def __post_init__(self) -> None:
        if self.window <= timedelta(0):
            raise ValueError("window must be greater than zero")
        if self.minimum_failures < 1:
            raise ValueError("minimum_failures must be at least one")
        if self.minimum_spray_accounts < 2:
            raise ValueError("minimum_spray_accounts must be at least two")


def _failure_bursts(
    events: list[LogonEvent], config: DetectionConfig
) -> list[dict[str, object]]:
    grouped: dict[tuple[str, str, str | None], list[LogonEvent]] = defaultdict(list)
    for event in events:
        if event.event_id in (4624, 4625):
            grouped[(event.username, event.source_ip, event.device_name)].append(event)

    findings: list[dict[str, object]] = []
    for (username, source_ip, device_name), account_events in sorted(
        grouped.items(), key=lambda item: (item[0][0], item[0][1], item[0][2] or "")
    ):
        account_events.sort(key=lambda event: event.timestamp)
        failures: list[LogonEvent] = []
        for event in account_events:
            if event.event_id == 4625:
                failures.append(event)
                continue
            if event.event_id != 4624:
                continue

            recent = [
                failure
                for failure in failures
                if timedelta(0) <= event.timestamp - failure.timestamp <= config.window
            ]
            if len(recent) >= config.minimum_failures:
                finding: dict[str, object] = {
                    "alert": "repeated_failures_then_success",
                    "severity": "medium",
                    "failed_attempts": len(recent),
                    "first_failure": recent[0].timestamp.isoformat(),
                    "last_failure": recent[-1].timestamp.isoformat(),
                    "source_ip": source_ip,
                    "success_time": event.timestamp.isoformat(),
                    "username": username,
                    "summary": (
                        f"{len(recent)} failed logons were followed by a success "
                        f"for {username} from {source_ip}."
                    ),
                    "recommended_action": (
                        "Validate the sign-in with the account owner and review "
                        "nearby identity and endpoint events."
                    ),
                }
                if device_name:
                    finding["device_name"] = device_name
                findings.append(finding)
            failures = [
                failure
                for failure in failures
                if event.timestamp - failure.timestamp <= config.window
            ]
    return findings


def _password_spray(
    events: list[LogonEvent], config: DetectionConfig
) -> list[dict[str, object]]:
    by_source: dict[str, list[LogonEvent]] = defaultdict(list)
    for event in events:
        if event.event_id == 4625:
            by_source[event.source_ip].append(event)

    findings = []
    for source_ip, source_events in sorted(by_source.items()):
        source_events.sort(key=lambda event: event.timestamp)
        active: list[LogonEvent] = []
        last_alert: datetime | None = None
        for event in source_events:
            active = [
                prior
                for prior in active
                if timedelta(0) <= event.timestamp - prior.timestamp <= config.window
            ]
            active.append(event)
            accounts = sorted({item.username for item in active})
            if len(accounts) < config.minimum_spray_accounts:
                continue
            if last_alert and event.timestamp - last_alert <= config.window:
                continue

            findings.append(
                {
                    "alert": "failed_logons_across_multiple_accounts",
                    "severity": "medium",
                    "distinct_accounts": len(accounts),
                    "accounts": accounts,
                    "first_failure": active[0].timestamp.isoformat(),
                    "last_failure": event.timestamp.isoformat(),
                    "source_ip": source_ip,
                    "summary": (
                        f"Failed logons targeted {len(accounts)} accounts from "
                        f"{source_ip} within the configured window."
                    ),
                    "recommended_action": (
                        "Check whether the source is an approved identity service "
                        "and review related authentication failures."
                    ),
                }
            )
            last_alert = event.timestamp
    return findings


def detect(
    events: list[LogonEvent], config: DetectionConfig | None = None
) -> list[dict[str, object]]:
    """Run the lab's detections using only the supplied event records."""
    settings = config or DetectionConfig()
    findings = _failure_bursts(events, settings) + _password_spray(events, settings)
    return sorted(
        findings,
        key=lambda finding: (
            str(finding["last_failure"]),
            str(finding["alert"]),
            str(finding["source_ip"]),
        ),
    )
