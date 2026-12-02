---
name: ics-static-triage
description: "Trace an attacker-controlled ICS input to an unsafe sink with IDA and record a dynamic-testable hypothesis. Static evidence is a hypothesis, never a confirmed finding."
mcps: [ida-pro-mcp]
---

# ICS Static Triage

Use this skill when the intent stage is `static`. You produce **hypotheses**, each with a concrete dynamic test.

## Before you start

- Load this skill to unlock the IDA MCP tools.
- Confirm the component id and the entry point id from the intent/inventory.
- If IDA is not `available` in `list_analysis_tools`, call `ask_operator` with the install/configure step and stop.

## IDA sequence

1. `idb_open(path=<component path>)` — open the binary/database.
2. `survey_binary` — functions, imports, strings, entry candidates.
3. `imports_query` / `imports` — dangerous API families: `memcpy`, `strcpy`, `strcat`, `sprintf`, `alloca`, `system`, `CreateProcess`, `ShellExecute`, `WinExec`, `CreateFile`, `LoadLibrary`, `RegSetValue`, crypto verification.
4. Locate the receiving function for the entry point:
   - network: `recv`/`WSARecv`/protocol dispatch;
   - file: `CreateFile`/`fopen`/`ReadFile`/parser entry;
   - IPC: `ReadFile` on a pipe / COM method / shared memory;
   - CLI: `main`/`wmain`/argument parsing;
   - web: route handler.
5. `xrefs_to` and `decompile` forward from the input buffer to the sink. Use `trace_data_flow`/`find` for repetitive parsing loops.
6. Check the sink:
   - length arithmetic, integer overflow, signedness;
   - missing bounds check before a copy;
   - attacker-controlled format string;
   - path used without normalization;
   - command string built from input;
   - auth comparison/validation that can be bypassed.
7. Confirm **attacker control** and **reachability**: who can reach the entry, what auth is required, what the service account is.

## Hypothesis record

Call `record_hypothesis` with:

- `component_id`, `entrypoint_id`;
- `title`, `vulnclass`, `cwe`;
- `function_name`, `function_rva`;
- `sink` (the exact copy/call), `source_path` (recv → parser → sink);
- `precondition` (network/local, auth, default config);
- `confidence` (`observed` only when you read the disassembly/xrefs directly);
- `static_evidence` (decompiled excerpt + xref chain + file hash);
- `proposed_test` (minimal input, trigger, breakpoint, expected observation). Write the breakpoint as a **relocatable** expression, not the image-base address: `bp <function_name>+<sink_rva - function_rva>` (e.g. `handle_import+0x35`), plus the expected register/stack state. x64dbg relocates the image, so `0x1400077d5` alone will not resolve at runtime.

A hypothesis is `static_supported` only when you have a function/RVA and a source→sink path. Otherwise leave it `proposed` and say what is missing.

## Refutations

A bounds check, auth gate, type constraint or unreachable path is a **refutation fact**, not a finding. Cite the function and line that blocks it. Same evidence bar as confirmations.

## Do not

- Do not start/stop/debug the target (that is `ics-dynamic`).
- Do not call `report_finding` from static evidence.
- Do not guess an RVA; if you cannot locate the function, say so.
- Do not merge distinct entry points/parameters into one hypothesis.

## Output

One consolidated fact for the intent plus one or more `record_hypothesis` rows. The planner will dispatch dynamic validation for `static_supported` hypotheses.
