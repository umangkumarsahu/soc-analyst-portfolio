# Detection tuning and validation

This lab is intentionally small enough to inspect end to end. Its two Python detections are exercises for learning event correlation; they are not validated production controls.

## What the rules look for

| Rule | Signal | Default threshold | Useful context |
|---|---|---|---|
| `repeated_failures_then_success` | Failed logons followed by a successful logon | 5 failures, same account/source/device, within 10 minutes | Account, source address, device (when supplied), time range, count |
| `failed_logons_across_multiple_accounts` | Failed logons against distinct accounts from one source | 5 accounts within 10 minutes | Account list, source address, first/last failure |

Both use Windows Security event IDs 4625 and 4624 in the synthetic input schema. The password-spray exercise intentionally reports failed logons across accounts even when no successful logon is present.

## Validation checklist

Before adapting a rule to a real SIEM or EDR:

1. Confirm the authoritative event source, field mappings, timestamp timezone, and event coverage.
2. Test a known-positive sequence and verify the resulting account, source, device, count, and time window.
3. Test benign patterns such as mistyped passwords, shared NAT egress, service accounts, approved automation, and scheduled jobs.
4. Check boundary behaviour (exactly at threshold, just below threshold, and just outside the time window).
5. Compare event volume and false-positive causes over a representative period; tune one variable at a time.
6. Document the reason, evidence, owner, review date, and expected effect of every tuning change.
7. Re-run the regression cases after changing a threshold or field mapping.

The CLI accepts `--window-minutes`, `--min-failures`, and `--min-spray-accounts`. These controls make it possible to explore the impact of a tuning choice on the supplied data without changing the source.

## Limitations

- Events are synthetic and use documentation-only addresses; there is no real SIEM, Defender tenant, identity provider, or ticketing integration.
- The analyzer does not enrich IPs, infer geolocation, establish user identity, or make containment decisions.
- Repeated failures do not prove compromise. Validate the original telemetry and consult the affected account or service owner.
- The demo's simplified Windows event schema does not capture all authentication types or policy details.
- Suppression, severity, and incident escalation must follow the organisation's own procedures.
