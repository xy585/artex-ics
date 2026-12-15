---
name: ics-dynamic-validation
description: "Reproduce a static ICS hypothesis in a clean lab process with a debugger, capture verifiable artifacts, and only then report an executed finding. Includes safety checkpoints."
mcps: [x64dbg]
---

# ICS Dynamic Validation

Use this skill when the intent stage is `dynamic` and the hypothesis is `static_supported`.

## Preconditions (all required)

1. The operator confirmed a VM snapshot / rollback point (`ask_operator` if not).
2. The target is local and in `task_local_scope`; no real PLC, no production network.
3. A debugger is available: `list_analysis_tools` shows `x64dbg` available/configured, or `cdb`, or use the manual fallback.
   - If no debugger: `ask_operator` with the one-line install/configure command and stop.
4. The hypothesis has a proposed test (input, trigger, breakpoint).

## Procedure

1. **Baseline** — start the target in a clean state with a valid input; record PID, version, hashes, and normal behavior.
2. **Craft** a minimal PoC (file bytes, network frame, IPC message, CLI args). Keep it deterministic and small; write it under the intent run directory.
3. **Attach/launch** the debugger to the target process. Set breakpoints at the sink and at the input entry. Enable first-chance exceptions and stack-overflow reporting.
4. **Trigger** the input through the real entry point. Capture:
   - breakpoint hits, registers, stack, buffer memory;
   - exception code, faulting address, module/RVA;
   - call stack and the exact input bytes that reached the sink.
5. **Classify** the effect: no effect / crash / controlled memory corruption / command execution / file read/write / auth bypass. Compare with baseline.
6. **Mitigations** — ASLR, DEP, CFG, GS, SEHOP; is the overwritten data attacker-controlled; is a control primitive plausible?
7. **Reproduce** from a fresh process at least twice; minimize the PoC; record exact steps.
8. **Capture artifacts**:
   - `poc` file, `debugger_log`, `crash_dump` (MDMP), `pcap` for network tests, `command_log`, screenshots.
   - `attach_artifact` each file, then `verify_artifact`.
9. **Update the hypothesis**:
   - `dynamic_confirmed` with `dynamic_evidence` and at least one verified artifact;
   - `dynamic_refuted` with the exact test and why it did not trigger;
   - `needs_info` if a sample/tool is missing.
10. **Report only executed results**: `report_finding` with `proof_basis=executed-lab` (or `executed-live` only outside a lab), `component_id`, `hypothesis_id`, `artifact_ids`, `ics_consequence`. A crash is not automatically RCE; state exactly what was observed.

## Safety

- Only target processes/services in `task_local_scope`. Never stop/kill a non-target service.
- Do not write to a PLC, do not send production protocol commands, do not persist, do not modify system files.
- Restore the target's original state and stop the debugger when done.
- If the target becomes unstable, stop, save the dump/log, and tell the operator.

## x64dbg headless (works without an MCP bridge)

`debug_run` drives `x64dbg/release/x64/headless.exe` with a script and an optional trigger. A launched debuggee may stop at the **system breakpoint**, then the **entry breakpoint**, before your sink breakpoint. Use enough `run` commands (usually two or three) and check the log for `System breakpoint reached!` / `INT3 breakpoint` before assuming the target is running. If the trigger gets `ConnectionRefused`, the debuggee was still paused: add another `run` and/or raise `trigger_delay_ms` (8000–12000). Example for a parser function:

```text
log "script-start"
bp handle_import+0x35
run
log "passed-entry"
run
log "hit-sink-after-copy"
savedata "{outdir}\stack.bin", rsp, 0x400
savedata "{outdir}\code.bin", rip, 0x40
log "done"
stop
```

Compute the offset from the hypothesis: `breakpoint = function_name + (sink_rva - function_rva)`. Do **not** use the absolute `0x140...` image-base address; x64dbg relocates the image. If the hypothesis only names the function without an offset, set `bp <function_name>`, dump the code at `rip`, and use capstone to find the call/return offset before the second run.

Call `debug_run` with `exe`, a `script`, and a `trigger` that sends the PoC after a delay long enough for the target to start (default 5s; 6–8s is safer):

```text
& 'C:\Program Files\Python314\python.exe' -I 'C:\artex-data\tasks\<task>\i<id>\send_poc.py'
```

Then `attach_artifact(kind="debugger_log", path=<log_path>)`, `attach_artifact(kind="poc", ...)`, and verify both. Inspect the saved stack file for the overflow pattern (e.g. many `0x41` bytes past the buffer) — that is the reproduced control/overwrite evidence.

If `debug_run` returns `found:false`, install x64dbg (`winget install x64dbg.x64dbg`) and recheck, or use the manual fallback.

## Manual fallback

If no debugger MCP/CLI is configured, use `ask_operator` with a single copy-pastable command for the operator to run in their own terminal (e.g. `cdb -p <pid> -c "bp ...;g"`), and ask them to paste the output. Record that output as `command_log`; the finding still needs the PoC and a reproducible result.

## Output

A `dynamic_confirmed`/`dynamic_refuted` hypothesis, verified artifacts, and (if confirmed) one executed finding with measured impact.
