# ICS Analysis Tools — Install & Configure

The platform never installs tools automatically. `System → Analysis Tools` shows
what is detected; this page lists the exact commands and configuration steps.
The LLM sees the same status through `list_analysis_tools` and must call
`ask_operator` (not guess/substitute) when a required capability is missing.

| Capability | Purpose | Install | Configure |
| --- | --- | --- | --- |
| IDA Pro 9.x | static decompile/xref | licensed installer | IDA MCP plugin or IDAPython headless |
| IDA MCP bridge | MCP tools for IDA | ida-pro-mcp plugin / HTTP server | System → MCP, name `ida-pro-mcp`, health check |
| x64dbg | dynamic breakpoints/registers/memory | `winget install x64dbg.x64dbg` | headless backend works out of the box; MCP bridge optional |
| cdb | CLI debugger fallback | Windows SDK Debugging Tools | on PATH or default Windows Kits path |
| Wireshark | pcap capture/read | `winget install WiresharkFoundation.Wireshark` | Npcap during install |
| Python + pefile | PE parsing/scripts | `pip install pefile` | `python` on PATH |
| Python + capstone | disassembly scripts | `pip install capstone` | user site-packages; do **not** use `python -I` |
| Process Monitor | file/registry/process tracing | `winget install Microsoft.Sysinternals.Suite` | keep Procmon.exe accessible |
| Sysinternals | handle/sigcheck/autoruns | same | CLI |
| WinAFL | coverage fuzzing (stretch) | build + DynamoRIO | afl-fuzz.exe / winafl.dll |
| Ghidra | static fallback | unzip Ghidra | optional |

## Fuzzing notes

- The `ics_fuzzer` role uses `skills/ics-fuzz/SKILL.md`. It records every run
  with `record_fuzz_campaign` and turns a reproducible crash into a fuzz-origin
  hypothesis plus a verified input artifact with `record_fuzz_crash`.
- A fuzz intent is marked `resource_class=heavy`; the engine runs at most
  `ics_heavy_worker_limit` heavy intents at a time (default 1), so a long fuzz
  run cannot occupy every worker.
- Prefer a bounded first pass with a valid seed corpus. If WinAFL is not
  available, the worker must `ask_operator` rather than guess a command.

## Notes

- **x64dbg headless**: the platform locates `release\x64\headless.exe` under the
  WinGet package (or `X64DBG_HEADLESS`). `debug_run`/`debug_attach` give each run
  a fresh `-userdir` so stale breakpoints never leak across runs.
- **Relocatable breakpoints**: use `function+offset`, e.g. `handle_import+0x35`.
  Do not use the image-base address (`0x140...`); ASLR relocates it.
- **Two-run pattern** (launch): the first `run` passes x64dbg's automatic entry
  breakpoint, the second reaches the script breakpoint. For `debug_attach` the
  process is already past entry, so one `run` is enough.
- **Isolated Python**: `-I` ignores user site-packages, so `capstone`/`pefile`
  installed with `pip --user` will not import. Drop `-I` or set `PYTHONPATH`.
- **MCP health**: an MCP server that is configured but unhealthy is shown as
  `installed_unconfigured`; the agent will ask the operator to fix it rather
  than silently using it.
