# ICS Phase 1 — Implementation Status

Date: 2026-12-02  
Platform: Windows 10 VM (native, Go 1.26), PostgreSQL 16.16 portable, ARTEX `task_kind=ics`.

This document records what was actually built and verified, not the target design
(that is `docs/ics/PHASE1_DESIGN.md`).

The final Windows binary is built with `-tags embedui`; the console is served at
`http://127.0.0.1:8787/dashboard` (the static root `/` is an external landing
route that does not export, so use `/dashboard`, `/function/tasks`,
`/function/findings`, or `System → Analysis Tools`).

---

## 1. What is implemented

### 1.1 Data model (`db/migrations/0016_ics.sql`, `db/ics.go`)

- `tasks.task_kind` (`network` default, `ics`) — the network path is untouched.
- `task_ics` — raw target request + resolution status + workflow stage.
- `software_targets`, `software_components`, `software_entrypoints` — resolved inventory.
- `analysis_hypotheses` — static hypotheses with a validated status machine.
- `evidence_artifacts` — PoC / debugger log / crash dump / pcap / IDB / command log.
- `task_local_scope` — host path/process/service scope.
- `task_attachments` — operator attachment index.
- `analysis_tool_status` — observed capability status.
- `findings.component_id / hypothesis_id / proof_basis / ics_consequence`.
- `db/ics_test.go` — PG tests for target/profile/workflow and hypothesis/artifact/finding proof.

### 1.2 Target intake + resolver

- `POST /api/tasks` accepts `task_kind:"ics"` and `target:{software_name, install_path, attachments_dir, notes}`.
- `agent.ResolveTarget` one-shot runs before goal decomposition. It is read-only and
  produces a structured profile through `set_target_profile`.
- Host tools: `host_list_software`, `host_locate_software`, `host_inspect_path`,
  `host_pe_info`, `host_hash_file`, `host_strings`, `host_list_services`,
  `host_list_processes`, `host_list_listeners`, `host_list_named_pipes`,
  `host_index_attachments`, `set_target_profile`.
- `task_local_scope` is written and validated; `attach_artifact` and the debugger
  refuse paths outside the scope/workdir.
- Ambiguous resolution pauses the task (`resolution_status=needs_operator`) and
  `POST /api/tasks/{id}/resolve-target` retries with an operator override.

### 1.3 Analysis tool capability layer

- Code-owned catalog (`agent/ics_catalog.go`, `agent.DefaultAnalysisTools()`):
  IDA Pro, IDA MCP, x64dbg (headless-capable), cdb, Wireshark, Python+pefile,
  Procmon, Sysinternals, WinAFL, Ghidra.
- Probing: files, commands, Python modules, MCP health. `installed_unconfigured`
  and `not_installed` are distinct; x64dbg headless counts as available with
  `FallbackOK`.
- `GET /api/analysis-tools`, `POST /api/analysis-tools/recheck`.
- `list_analysis_tools` agent tool + prompt guidance: use only available
  capabilities; a missing required capability becomes `ask_operator`.
- Startup probe + 10-minute staleness re-probe.
- Web page `System → Analysis Tools` (cards with status, version, path, install
  and configure guidance, recheck button). `npm run build` passes.

### 1.4 Workflow and agents

- Roles: `resolver`, `ics_planner`, `ics_worker`, `ics_recon`, `ics_static`,
  `ics_dynamic` (underscore keys; the old hyphen form violated the agents key
  constraint). The existing `retester`/`reporter` are reused.
- Intent schema extended with `stage`, `agent`, `skill`, `component_ids`,
  `entrypoint_ids`, `hypothesis_ids`.
- Planner prompt (`icsPlannerDefaultTmpl`) drives S1→S5, serial static→dynamic
  per hypothesis, parallel across components, and the tool-availability rule.
- Worker prompts + skills:
  - `ics-surface-recon` — attack surface only.
  - `ics-static-triage` — IDA/IDAPython, relocatable breakpoint offsets,
    `record_hypothesis`, never a static finding.
  - `ics-dynamic-validation` — x64dbg headless/MCP, two-run pattern, trigger,
    savedata, artifacts, executed-only findings.
  - `ics-impact-assessment` — primitive, ICS consequence, severity.
  - `ics-network-protocol` — pcap/tshark + minimal frame client.
- Tool bindings: ICS roles receive `record_fact`, `report_finding`, `ask_operator`,
  `mcp_status`, and the planner tools; `seedICSBindings` upgrades existing DBs.
- ICS proof gate: a finding proves a goal only when `proof_basis=executed-*` and
  it has at least one verified artifact; `prove_goal` uses
  `VerifyICSFindingProof` for ICS tasks.
- `report_finding` for ICS requires component/hypothesis/proof_basis and links
  verified artifact ids to the finding node.

### 1.5 Windows execution / debugger

- `agent/ics_debug_tools.go`: `debug_find_headless`, `debug_run`, `debug_attach`.
  `debug_run`/`debug_attach` drive `x64dbg/release/x64/headless.exe` with a
  script and a delayed trigger, expand `{outdir}`, enforce local scope, and save
  the debugger log.
- `agent/ics_exec_tools.go`: guarded `target_process_control`,
  `target_service_control`, `target_service_status` (scope-checked, `taskkill`/
  `sc.exe` only for target components).
- The x64dbg headless two-run pattern was verified manually:
  `bp handle_import+0x35`, first `run` passes the entry breakpoint, second hits
  the sink, `savedata` shows the stack overwritten with `0x41` bytes.

### 1.6 Lab target (`testdata/icslab`)

- `icslabd.exe` compiled with `/Od /Zi /GS-`, PDB shipped, console/service mode.
- TCP 9555 length-prefixed commands: `PING`, `IMPORT` (stack overflow),
  `DIAG` (arbitrary file read), `PROJECT` (heap overflow); named pipe
  `\\.\pipe\icslab_admin`.
- `build.ps1`, `install.ps1`, `uninstall.ps1`, samples, README.

### 1.7 Operations

- `scripts/ics/setup-postgres.ps1` — portable PostgreSQL 16, no admin.
- `scripts/ics/run.ps1` — build + run the backend.
- `docs/ics/PHASE1_DESIGN.md` — the design and WBS.

---

## 2. Verified end-to-end run (task #2)

Target: `C:\ICSLab` (rebuilt `/Od /Zi` binary, SHA-256 `4a3c50…`).  
Task: `task_kind=ics`, goal "find and dynamically validate a memory-corruption or
information-disclosure vulnerability", timeout 7200s.

Observed:

1. Resolver located `ICSLab`, 7 components, 5 entrypoints, scope, attachments.
2. Planner dispatched two recon intents and one static intent.
3. Recon mapped the TCP framing and `.icsp` format; static produced three
   `static_supported` hypotheses:
   - `IMPORT` stack overflow in `handle_import` (RVA `0x77a0`, sink `0x77d5`)
   - `.icsp` heap overflow in `handle_project` (RVA `0x78c0`)
   - `DIAG` arbitrary file read in `handle_diag` (RVA `0x7810`)
4. The planner dispatched dynamic intents for hypotheses #3 and #5.
5. Dynamic worker #2 confirmed hypothesis #5 by sending a `DIAG` PoC and
   recording the returned `icslab.ini` / `win.ini` content. It attached and
   verified:
   - `poc` (diag_poc.py)
   - `command_log`
   - output files `out_win_ini.bin`, `out_icslab_ini.bin`, `out_neg.bin`,
     reproduction run
6. It called `report_finding` with `proof_basis=executed-lab`,
   `component_id=7`, `hypothesis_id=5`, `ics_consequence`; the finding is
   severity high.
7. The reporter generated a 13 KB Markdown report.
8. The planner called `prove_goal(goal 47, evidence node 59)`; the goal is `met`,
   the task is `done`, and the exploration edge is `59 --proves--> 47`.
9. Two dynamic/static facts and three hypotheses remain in the graph; the
   stack-overflow dynamic intent was cancelled when the task completed because
   the OR-goal was already satisfied by the file-read finding.

Result: the core ICS loop (resolve → surface → static hypothesis → dynamic
evidence → finding → report → goal) runs end to end on Windows.

**Final state after the embedded-UI rebuild** (`task 2`):

- workflow stage `verify`; 7 components, 5 entrypoints
- 3 hypotheses: 2 `static_supported`, 1 `dynamic_confirmed`
- 1 executed finding (high), 10 verified artifacts
- goals: 1/2 met (the original OR-goal is met; the added stack-overflow goal
  #61 remains open with intent #63 in the graph)
- tools: IDA Pro, Python+pefile, WinAFL, Wireshark, x64dbg available;
  cdb/Ghidra/Procmon/Sysinternals not installed; IDA MCP not configured
- UI: `/dashboard`, `/function/tasks`, `/system/analysis-tools` return 200

### 2.1 Additional stack-overflow validation

After the first goal was met, a second human goal was added for hypothesis #3
(the `IMPORT` stack overflow). The dynamic worker used `debug_attach` against
the live daemon with a Python PoC (291-byte `IMPORT` frame). The debugger log
records:

```text
[poc] target 127.0.0.1:9555  payload_len=0x11f  frame_len=0x123
EXCEPTION_DEBUG_INFO:
  ExceptionCode: C0000005 (EXCEPTION_ACCESS_VIOLATION)
  ExceptionAddress: icslabd.00007FF76A3A7800   ; handle_import+0x60 = ret
  ExceptionInformation[00]: 0000000000000000 Read
  ExceptionInformation[01]: FFFFFFFFFFFFFFFF Inaccessible Address
First chance exception on 00007FF76A3A7800
```

`handle_import+0x60` is the function's `ret`; the saved return address was
overwritten by the 0x41 payload and the `ret` faulted. The platform also recorded
an earlier manually verified x64dbg headless run whose `savedata` stack dump
contained hundreds of `0x41` bytes at `rsp+0x30` with `rip` at
`handle_import+0x3a`. This is executed-lab evidence for a stack-buffer-overflow /
control-flow corruption. The final server restart resumed the task; intent #63
(dynamic validation of hypothesis #3) and goal #61 remain in the graph, so the
follow-up can attach the AV log/stack dump and close goal #61 without redoing
the static analysis. The first goal (#47, OR info-disclosure/memory-corruption)
is already met by the executed file-read finding.

---

## 3. How to run

```powershell
# 1. Portable PostgreSQL
powershell -ExecutionPolicy Bypass -File scripts\ics\setup-postgres.ps1

# 2. Build and run ARTEX-ICS (admin shell recommended for debugging/service control)
powershell -ExecutionPolicy Bypass -File scripts\ics\run.ps1
```

Open `http://127.0.0.1:8787`, set the admin password with the setup token from
the console. For an ICS task:

```json
{
  "task_kind": "ics",
  "target": {
    "software_name": "ICSLab",
    "install_path": "C:\\ICSLab",
    "attachments_dir": "C:\\ICSLab\\samples"
  },
  "goal": "Find and dynamically validate a memory-corruption or information-disclosure vulnerability [targetless]",
  "timeout_seconds": 7200
}
```

`[targetless]` is only needed by the network goal gate; an ICS goal otherwise
carries its target in `target`.

---

## 4. Fixes made during the end-to-end run

- **PowerShell JSON field tags**: `hostSoftware/hostService/hostProcess/hostListener`
  used snake_case tags while PowerShell emits PascalCase (`ProcessId`,
  `LocalPort`, `OwningProcess`, `DisplayName`). Every field decoded as zero,
  which made the listener inventory look degraded and made the guarded process
  tools refuse the real target. Tags now match the wire names; a regression test
  (`agent/ics_host_windows_test.go`) covers all four shapes.
- **x64dbg stale breakpoints**: x64dbg persists breakpoints in its user
  directory, so a breakpoint from an earlier run could fire before the script's
  own `log`/`savedata` lines. `debug_run`/`debug_attach` now pass a fresh
  `-userdir` per run.
- **Guarded process/service tools**: `target_process_control`,
  `target_service_control`, `target_service_status` were added and scope-checked.
- **Tool catalog fallback**: x64dbg headless counts as `available` even without
  an MCP bridge (`FallbackOK`); the planner no longer refuses dynamic work when
  x64dbg is installed headless-only.

## 5. Known gaps / next work

- The listener/process JSON parse is fixed and tested; re-run a task to confirm
  the resolver now records live ports/PIDs directly instead of falling back to
  config/log evidence.
- x64dbg MCP is not configured; the headless backend is the working dynamic
  path. The x64dbg catalog shows `available` via `FallbackOK`. A native MCP
  bridge can be added without changing the workflow.
- The stack-overflow dynamic intent did not complete in this run (the task's
  OR-goal was met by the file-read finding). A dedicated "memory corruption only"
  goal/task should exercise `debug_run`/`debug_attach` end to end. The headless
  stack-dump mechanics were verified manually.
- `findings.report_state` remains `none` even though the report body is saved;
  align the reporter's save path with the report state field.
- The PowerShell safety floor (destructive command deny/path checks) is not yet
  a full parser; privileged actions are steered through guarded host tools, but
  raw Bash/PowerShell remains possible. Treat the VM as a dedicated lab.
- The task detail UI does not yet render the target/component/hypothesis panels;
  the API endpoints exist (`/api/tasks/{id}/target`, `/workflow`,
  `/hypotheses`, `/artifacts`, `/components`, `/entrypoints`). The Analysis Tools
  page is implemented.
- Linux target support, WinAFL harness automation, kernel/driver analysis, and
  remote runners are out of phase-1 scope.

---

## 6. Test commands used

```powershell
ARTEX_PG_DSN="postgres://postgres@127.0.0.1:5432/artex?sslmode=disable" go test ./db -run 'TestICS' -count=1
go build ./...
go build -o artex.exe ./cmd/artex
cd web; npm run build
```

Manual x64dbg headless validation:

```text
bp handle_import+0x35
run              ; passes the automatic entry breakpoint
run              ; stops after the vulnerable memmove
savedata "{outdir}\stack.bin", rsp, 0x400
```

The saved stack contained hundreds of `0x41` bytes; the code at `rip` was the
instruction after the `memmove` in `handle_import`.
