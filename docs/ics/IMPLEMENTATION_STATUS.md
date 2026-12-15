# ICS Native — Implementation Status

Date: 2026-12-07  
Platform: Windows 10/11 (native, Go 1.26), portable PostgreSQL 16, embedded Next.js UI.

This document records what is actually implemented and verified, not the target
design (that is `PHASE1_DESIGN.md`).

---

## 1. Task model (ICS native)

- Every task created through the UI/API is an ICS analysis task. The task form
  requires **name**, **target** (free-form: path/product/description) and
  **goals** (free-form vulnerability objective).
- `task_ics.target_text` / `goals_text` hold the raw operator input; legacy
  `software_name`/`notes` are kept in sync.
- `tasks.task_kind` remains for historical rows only; new tasks use `ics` and
  the application no longer branches on it.
- The resolver runs before goal decomposition for every task. Ambiguous
  resolution is reported to the operator instead of planning against a guess.
- Goal decomposition is ICS-specific and Chinese: it extracts constraints, then
  abstracts the operator's goals into 1–4 verifiable final goals (not analysis
  steps).

## 2. Assets

Three-level inventory plus surfaces and evidence:

- `software_targets` — the abstract analysis target (product/version/install root).
- `software_components` — EXE/DLL/service/driver/config/plugin/sample/updater.
- `software_functions` — functions/handlers/basic blocks (name, RVA, purpose,
  origin, status such as `analyzed`/`fuzz_target`/`fuzz_done`).
- `software_entrypoints` — network/file/IPC/web/CLI/registry/update surfaces.
- `fuzz_campaigns` — target/harness/corpus/args/status/crash count.
- `analysis_hypotheses` now records `origin` (`static`/`fuzz`/`dynamic`/...) and
  an optional `function_id`.
- `evidence_artifacts` — PoC / debugger log / crash dump / pcap / IDB / command log.

UI:

- `Function → Analysis assets`: aggregate target → component → function /
  entrypoint / hypothesis view across tasks.
- Task detail → `Target & analysis`: target card and tabs for components,
  functions, entry points, hypotheses and fuzz campaigns.

## 3. Multi-method analysis

- Planner prompt treats static analysis, fuzzing and dynamic validation as
  complementary methods chosen per situation, not a fixed pipeline.
- Explicit playbooks: static→fuzz (unproven reachability/opaque code),
  fuzz→static/dynamic (crash triage), static→dynamic (strong hypothesis).
- `ics_fuzzer` role + `ics-fuzz` skill: WinAFL/AFL++/libFuzzer or a minimal
  protocol client; bounded first run; crash minimization; `record_fuzz_crash`
  creates a fuzz-origin hypothesis with a verified input artifact.
- Tools: `upsert_function`, `list_functions`, `record_fuzz_campaign`,
  `list_fuzz_campaigns`, `record_fuzz_crash`.
- Intents carry `resource_class` (light/normal/heavy) and `est_minutes`.

## 4. Resource-aware worker scheduling

- Worker pool size is a range (default min 3, max 5). The engine spawns the max
  once and lowers the effective limit when host CPU/memory pressure is high
  (Windows `GlobalMemoryStatusEx` + `GetSystemTimes`; Linux `/proc`).
- Long-running (heavy) intents are capped independently (default 1). The
  claim path skips heavy intents while the cap is reached, so a fuzz campaign
  cannot occupy every worker.
- Settings: `workers_min`, `workers_max`, `ics_heavy_worker_limit` (legacy
  `workers` remains an alias for max).

## 5. Reports

- `reporter` writes Chinese Markdown reports with ICS-specific sections:
  概述 / 影响 / 量化影响 / 受影响范围 / 复现步骤 / 证据 / PoC / 根因分析 /
  ICS 影响评估 / 修复建议 / 局限性.
- Evidence artifacts (kind/path/SHA-256) are included in the appendix; static-only
  findings are labeled as potential, not confirmed.

## 6. Setup / run

- `scripts/ics/setup.ps1`
  - Option 1 (`-Mode init`): install portable PostgreSQL if `psql` is absent,
    initialize/start the cluster, create the `artex` role and database, write
    `config.yaml` with matching credentials, install portable Node.js LTS if
    `npm` is absent, build the frontend, embed it, and build `artex.exe`.
  - Option 2 (`-Mode rebuild`): rebuild frontend + backend only.
- `scripts/ics/run.ps1`: starts PostgreSQL if not listening, then launches the
  prebuilt `artex.exe` without recompiling.
- Root convenience wrappers: `setup.bat`, `run.bat`.

## 7. Configuration

- `config.yaml` (or `config.json`) is read from `ARTEX_CONFIG`, the current
  directory, or the executable directory.
- Database resolution: `ARTEX_PG_DSN` > `ARTEX_PG_*` env > `config.yaml`.

## 8. Verified

- `go build ./...` and `go build -tags embedui` succeed.
- `go test ./db ./config ./agent` pass except the environment-dependent
  Windows symlink test (`TestOpenScanOutputConfinement`, requires symlink
  privilege).
- `go test ./server` passes except environment-dependent tests (`TestExecPython`
  needs `python` on PATH; `TestSkillRelPath` is a Windows separator test).
- `npx tsc --noEmit`, `next build` (static export) and the i18n checks pass.

## 9. Known gaps / next work

- Real CODESYS end-to-end validation is still conditional on a lab VM with the
  product installed; `testdata/icslab` remains the deterministic target.
- WinAFL harness automation is left to the fuzzer worker/skill; the platform
  records campaigns and crashes but does not yet auto-generate harnesses for
  arbitrary parsers.
- Linux target support, kernel/driver analysis and remote runners remain out of
  scope for this phase.
- Legacy network-only UI/tooling not touched by the ICS redesign is still
  present; remove incrementally as those areas are modified.
