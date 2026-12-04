# Account compromise triage playbook

## Purpose and scope

Use this checklist when sign-in telemetry suggests that an account may have been accessed unexpectedly. Follow the organisation's incident severity model, identity policies, and escalation paths; this document is a training template, not an instruction to take action in a live tenant.

## 1. Validate and scope

- Record the alert ID, detection source, UTC time range, analyst, and current status.
- Confirm the account, source address, device/host, authentication result, and relevant event IDs in the authoritative log source.
- Compare the activity with the user's expected location, work schedule, known devices, recent travel, and approved changes.
- Search the surrounding time window for related sign-ins, MFA challenges, password changes, new sessions, and other affected accounts.
- Treat geolocation and IP reputation as context, not proof by themselves.

## 2. Assess impact

- Determine which resources and roles the account can access.
- Check for unusual authentication methods, new devices, privilege changes, or activity following the suspicious sign-in.
- Establish whether the pattern is isolated, repeated, or part of a wider incident.
- Preserve the relevant event records and note the source, query, time range, and any limitations.

## 3. Coordinate response

- Escalate according to the incident severity matrix and notify the identity or endpoint response owner.
- Recommend containment through approved identity procedures when evidence and severity justify it; obtain the required owner approval.
- Coordinate user verification and recovery with the service desk or account owner using a trusted channel.
- Do not disable accounts, revoke sessions, or make tenant changes solely on the basis of this demo alert.

## 4. Document and close

Record:

- Summary and disposition (true positive, benign, or inconclusive)
- Timeline in UTC and affected account, devices, and services
- Evidence reviewed and evidence still needed
- Actions taken, approving owner, and outstanding risks
- User or business impact, recovery status, and follow-up owner
- Detection gaps, false-positive cause, and proposed tuning

Close only when response ownership is clear, evidence is retained under policy, and required follow-up work is tracked.
