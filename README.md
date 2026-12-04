# SOC Analyst Portfolio Lab

A small, defensive portfolio project built around common SOC Analyst tasks: reviewing authentication events, identifying signals that merit investigation, documenting a repeatable response, and tuning detections. All included event data is fabricated; the tools run locally and make no network connections.

## What is included

- `triage/`: a Python command-line tool that spots repeated Windows logon failures followed by a successful logon from the same source and account.
- `detections/`: Sigma-style examples for repeated logon failures and suspicious PowerShell launch options, plus a Microsoft Defender Advanced Hunting query template.
- `playbooks/account-compromise.md`: an investigation and response checklist, including evidence handling and escalation.
- `samples/`: synthetic JSON Lines data for the triage tool.
- `tests/`: standard-library unit tests for the detection logic and input validation.

The thresholds and field mappings are illustrative starting points, not production-ready controls. Validate and tune them against an organisation's telemetry, policies, and false-positive patterns before operational use.
The Defender query is not run by the local demo and must be checked in the target tenant's Advanced Hunting schema before use.

## Run locally

Requires Python 3.10 or later. No third-party packages are needed.

```bash
python -m unittest discover -s tests -v
python -m triage.cli samples/auth_events.jsonl
```

The command prints a JSON report. A clean run with no matching events returns an empty `findings` list. Malformed input is reported with its line number and a non-zero exit status.

To try a different file:

```bash
python -m triage.cli path/to/events.jsonl
```

Each input line must be a JSON object with `timestamp` (ISO 8601, with timezone), `event_id` (Windows Security event ID), `username`, and `source_ip`. The demo correlates event ID `4625` (failed logon) with `4624` (successful logon) over a ten-minute window, using a minimum of five earlier failures for the same account and source IP.

## Example output

```json
{
  "findings": [
    {
      "alert": "repeated_failures_then_success",
      "failed_attempts": 5,
      "first_failure": "2026-01-15T10:01:00+00:00",
      "last_failure": "2026-01-15T10:05:00+00:00",
      "source_ip": "192.0.2.44",
      "success_time": "2026-01-15T10:06:00+00:00",
      "username": "demo.user"
    }
  ]
}
```

The IP addresses use documentation-only ranges. The sample contains both a matching sequence and benign events to make basic triage and validation possible without a live endpoint or tenant.

## Analyst workflow represented

1. Validate the alert and confirm the time range, account, source, and affected host in the original telemetry.
2. Check whether the activity matches an approved change, known service, or expected user behaviour.
3. Assess account and endpoint impact; preserve relevant event records and document evidence sources.
4. Follow the organisation's incident process for containment and recovery; involve the appropriate identity, endpoint, and business owners.
5. Record a disposition and tune thresholds only after reviewing false positives and coverage.

This lab is for learning and demonstration. It does not connect to Microsoft Defender, ServiceNow, or any production environment, and it does not claim hands-on access to those systems.
