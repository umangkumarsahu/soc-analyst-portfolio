# SOC Analyst Portfolio Lab

A small, defensive portfolio project built around common SOC Analyst tasks: reviewing authentication events, identifying signals that merit investigation, documenting a repeatable response, and tuning detections. All included event data is fabricated; the tools run locally and make no network connections.

## What is included

- `triage/`: a Python command-line tool that spots repeated Windows logon failures followed by a successful logon, and failures across multiple accounts from one source.
- `detections/`: Sigma-style examples for repeated logon failures and suspicious PowerShell launch options, plus a Microsoft Defender Advanced Hunting query template.
- `playbooks/account-compromise.md`: an investigation and response checklist, including evidence handling and escalation.
- `docs/detection-tuning.md`: a safe tuning workflow, validation cases, and limitations of the demo rules.
- `docs/incident-notes-template.md`: a handoff-ready investigation record template.
- `.github/workflows/tests.yml`: continuous integration on Python 3.10, 3.12, and 3.13.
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

The command prints a JSON report with event totals, per-rule counts, analyst context, and findings. A clean run with no matching events returns an empty `findings` list. Malformed input is reported with its line number and a non-zero exit status.

To try a different file:

```bash
python -m triage.cli path/to/events.jsonl
```

Tune the lab thresholds without editing code:

```bash
python -m triage.cli --window-minutes 15 --min-failures 7 --min-spray-accounts 6 samples/auth_events.jsonl
```

Each input line must be a JSON object with `timestamp` (ISO 8601, with timezone), `event_id` (Windows Security event ID), `username`, and `source_ip`. `device_name` is optional. The first rule correlates event ID `4625` (failed logon) with `4624` (successful logon) over a ten-minute window, using a minimum of five earlier failures for the same account, source, and device (when present). The second rule finds five distinct accounts with failed logons from one source in the same window. All three thresholds can be changed through command-line options.

## Example output

```json
{
  "summary": {
    "events_processed": 13,
    "findings_total": 2,
    "findings_by_alert": {
      "failed_logons_across_multiple_accounts": 1,
      "repeated_failures_then_success": 1
    },
    "window_minutes": 10,
    "minimum_failures": 5,
    "minimum_spray_accounts": 5
  },
  "findings": [
    {
      "alert": "repeated_failures_then_success",
      "severity": "medium",
      "failed_attempts": 5,
      "first_failure": "2026-01-15T10:01:00+00:00",
      "last_failure": "2026-01-15T10:05:00+00:00",
      "source_ip": "192.0.2.44",
      "success_time": "2026-01-15T10:06:00+00:00",
      "username": "demo.user",
      "summary": "5 failed logons were followed by a success for demo.user from 192.0.2.44.",
      "recommended_action": "Validate the sign-in with the account owner and review nearby identity and endpoint events."
    },
    {
      "alert": "failed_logons_across_multiple_accounts",
      "severity": "medium",
      "distinct_accounts": 5,
      "accounts": ["demo.five", "demo.four", "demo.one", "demo.three", "demo.two"],
      "first_failure": "2026-01-15T10:10:00+00:00",
      "last_failure": "2026-01-15T10:14:00+00:00",
      "source_ip": "192.0.2.99",
      "summary": "Failed logons targeted 5 accounts from 192.0.2.99 within the configured window.",
      "recommended_action": "Check whether the source is an approved identity service and review related authentication failures."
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

This lab is for learning and demonstration. It does not connect to Microsoft Defender, ServiceNow, or any production environment, and it does not claim hands-on access to those systems. The Python rules are simplified exercises rather than validated Sigma or Microsoft Defender detections.
