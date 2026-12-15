---
name: ics-surface-recon
description: "Map the attack surface of a Windows/ICS software component: services, listeners, files/project formats, IPC, web routes, CLI/registry and update/license inputs. Produces entry points and trust boundaries, never vulnerability claims."
---

# ICS Surface Recon

Use this skill when the intent stage is `recon`. Your output is an **attack-surface inventory**, not a finding.

## Inputs

- Target profile: product, install root, components, existing entry points.
- `list_software_components`, `list_entrypoints`, `workflow_status`.
- Attachments (samples/pcap/docs) already indexed by the resolver.

## Method

For each **unmapped** component:

1. **Metadata** — `host_pe_info`: architecture, subsystem, imports, exports, version, signature. `host_strings`: protocol names, paths, URLs, commands, error strings, default credentials, PDB paths.
2. **Runtime** — `host_list_services` (name, ImagePath, account, state), `host_list_processes` (PID/path/cmdline), `host_list_listeners` (address/port/PID), `host_list_named_pipes`. Map each listener/PID to its component; a listener with no mapped process is itself a finding for the recon report.
3. **File/format** — from the install tree and attachments, identify project/config/license/update formats. Record the sample path and a magic/extension guess. Do **not** parse attacker input yet; that is static/dynamic work.
4. **Web** — if a web server or management UI exists, record the root URL and visible routes; authentication is `unknown` unless you have evidence.
5. **IPC** — named pipes, COM registrations, local sockets, shared-memory names; record the name and the owning component.
6. **Update/license** — updater binaries, package extensions, license files, signature checks; record the input path.
7. **Trust boundary** — for each entry point, state what attacker position can reach it (network/local/user) and what privileged operation it reaches (service account, file write, PLC command, config).

## Output rules

- Entry points are surfaces: `kind` (network/file/ipc/web/cli/registry/plugin/update), `address`/format, `protocol`, `auth_required` only when evidenced, `trust_boundary`, `sample_path`.
- If a surface is not reachable from an attacker position, say so — that is valuable.
- Do **not** record hypotheses or findings in this skill. If you see a suspicious sink, write it as a fact for the planner.
- Consolidate one intent's result into one fact; do not write one fact per attribute.

## Tool notes (Windows)

- The Bash tool runs PowerShell. Prefer host tools over raw commands.
- `host_inspect_path` is bounded: depth ≤ 4, ≤ 2000 entries. Do not walk a whole drive.
- Wireshark capture (`pcap_*`) is only for passive baselining; active protocol tests belong to dynamic validation.

## Handoff

- Missing sample/format → `ask_operator` with the exact file the operator should provide.
- Missing Wireshark/IDA → `ask_operator` with the install command; stop.
