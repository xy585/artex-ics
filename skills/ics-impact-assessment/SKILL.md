---
name: ics-impact-assessment
description: "Assess an ICS finding's impact: primitive, attacker position, preconditions, mitigations, ICS consequence (safety/availability/integrity/confidentiality), and severity. Prevents crash-to-RCE overclaim."
---

# ICS Impact Assessment

Use this skill after a hypothesis is `dynamic_confirmed` and before `report_finding`.

## Primitive

Classify exactly what you observed:

- information disclosure (what data, how much);
- denial of service (which process/service, recovery);
- out-of-bounds read/write (which memory, controlled or not);
- control-flow hijack (EIP/RIP control, mitigations, chain feasibility);
- command execution (which account, output);
- authentication/authorization bypass (what was accessed);
- file read/write/path traversal (which path);
- configuration/logic tampering.

If the observed effect is only a crash, say **DoS** — do not infer RCE.

## Attacker position and preconditions

- Network / adjacent / local; which interface/port.
- Authentication and role required; default config exploitable?
- Service account (LocalSystem / admin / user) and resulting privileges.
- Any downstream control between the trigger and the goal.

## ICS consequence (separate from CVSS)

- **Safety**: could it affect a physical process or safety function?
- **Availability**: stop/restart/DoS runtime or PLC?
- **Integrity**: unauthorized logic download, tag write, config change?
- **Confidentiality**: project/credentials/network topology?
- **Blast radius**: process, host, segment, plant.

## Severity guidance

| Level | Guidance |
| --- | --- |
| Critical | unauthenticated network RCE/SYSTEM with PLC/safety impact; unauthorized logic download; safety bypass |
| High | authenticated RCE/SYSTEM; unauthenticated runtime DoS; bulk credential leak; local privilege escalation |
| Medium | local-user privilege escalation; single-file info leak; authenticated DoS |
| Low | low-impact info leak; hardening gap; hard-to-reach crash |
| Info | defense-in-depth |

State CVSS 3.1/4.0 only if you can justify every metric. Do not inflate.

## Measured impact

Write the attacker outcome as a number with a denominator where possible ("commands executed: 2, output returned: yes", "3 of 20 payload variants crashed; 17 rejected"). State what was **not** tested.

## Output fields for report_finding

- `severity`, `ics_consequence`
- `evidence` (what was observed, not what might be possible)
- `counterevidence` (what failed/blocked)
- `confidence_rationale` (why the benign explanation is ruled out)
- `proof_basis` (executed-lab unless the goal is explicitly static)
