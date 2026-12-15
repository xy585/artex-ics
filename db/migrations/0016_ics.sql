-- ICS (industrial control software) analysis support.
--
-- Additive only: the original network-pentest path keeps task_kind='network'
-- and never reads these tables. An ICS task is marked in tasks.task_kind and
-- gets its raw target request in task_ics; the resolver fills the software
-- inventory, local scope and attachments, and the workflow roles fill
-- hypotheses and evidence artifacts.

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS task_kind TEXT NOT NULL DEFAULT 'network';
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_task_kind_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_task_kind_check CHECK (task_kind IN ('network','ics'));

-- Raw target request + resolution/workflow state for an ICS task.
CREATE TABLE IF NOT EXISTS task_ics (
    task_id           BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    software_name     TEXT NOT NULL DEFAULT '',
    install_path      TEXT NOT NULL DEFAULT '',
    attachments_dir   TEXT NOT NULL DEFAULT '',
    notes             TEXT NOT NULL DEFAULT '',
    stage             TEXT NOT NULL DEFAULT 'resolve'
                      CHECK (stage IN ('resolve','surface','static','dynamic','impact','verify','report','done')),
    resolution_status TEXT NOT NULL DEFAULT 'pending'
                      CHECK (resolution_status IN ('pending','resolved','needs_operator','failed')),
    last_error        TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Resolved product (one per task in phase 1; the unique key keeps retries idempotent).
CREATE TABLE IF NOT EXISTS software_targets (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    product          TEXT NOT NULL,
    vendor           TEXT NOT NULL DEFAULT '',
    version          TEXT NOT NULL DEFAULT '',
    install_root     TEXT NOT NULL DEFAULT '',
    platform         TEXT NOT NULL DEFAULT 'windows',
    arch             TEXT NOT NULL DEFAULT '',
    signature_status TEXT NOT NULL DEFAULT '',
    confidence       REAL NOT NULL DEFAULT 0,
    resolution       JSONB NOT NULL DEFAULT '{}',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, product, install_root)
);
CREATE INDEX IF NOT EXISTS idx_software_targets_task ON software_targets(task_id);

-- Executables, DLLs, services, configs, project samples, drivers, plugins...
CREATE TABLE IF NOT EXISTS software_components (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    target_id      BIGINT NOT NULL REFERENCES software_targets(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL DEFAULT 'other',
    role           TEXT NOT NULL DEFAULT '',
    name           TEXT NOT NULL,
    path           TEXT NOT NULL DEFAULT '',
    sha256         TEXT NOT NULL DEFAULT '',
    version        TEXT NOT NULL DEFAULT '',
    arch           TEXT NOT NULL DEFAULT '',
    service_name   TEXT NOT NULL DEFAULT '',
    process_name   TEXT NOT NULL DEFAULT '',
    account        TEXT NOT NULL DEFAULT '',
    ports          JSONB NOT NULL DEFAULT '[]'::jsonb,
    protocols      JSONB NOT NULL DEFAULT '[]'::jsonb,
    status         TEXT NOT NULL DEFAULT 'untested'
                   CHECK (status IN ('untested','mapped','static_done','dynamic_done','reported','excluded')),
    extra          JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, kind, path, sha256)
);
CREATE INDEX IF NOT EXISTS idx_software_components_task ON software_components(task_id, status);

-- Attack surface entries discovered in the surface-mapping stage.
CREATE TABLE IF NOT EXISTS software_entrypoints (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    component_id   BIGINT NOT NULL REFERENCES software_components(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL DEFAULT 'other',
    address        TEXT NOT NULL DEFAULT '',
    protocol       TEXT NOT NULL DEFAULT '',
    input_format   TEXT NOT NULL DEFAULT '',
    auth_required  BOOLEAN,
    trust_boundary TEXT NOT NULL DEFAULT '',
    sample_path    TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open','static_done','dynamic_done','excluded')),
    extra          JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, component_id, kind, address, protocol)
);
CREATE INDEX IF NOT EXISTS idx_software_entrypoints_task ON software_entrypoints(task_id, status);
CREATE INDEX IF NOT EXISTS idx_software_entrypoints_component ON software_entrypoints(component_id);

-- A static hypothesis: an attacker-controlled input traced to an unsafe sink.
CREATE TABLE IF NOT EXISTS analysis_hypotheses (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id    BIGINT NOT NULL,
    node_id           BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    component_id      BIGINT REFERENCES software_components(id) ON DELETE SET NULL,
    entrypoint_id     BIGINT REFERENCES software_entrypoints(id) ON DELETE SET NULL,
    title             TEXT NOT NULL,
    vulnclass         TEXT NOT NULL DEFAULT '',
    cwe               TEXT NOT NULL DEFAULT '',
    function_name     TEXT NOT NULL DEFAULT '',
    function_rva      TEXT NOT NULL DEFAULT '',
    sink              TEXT NOT NULL DEFAULT '',
    source_path       TEXT NOT NULL DEFAULT '',
    precondition      TEXT NOT NULL DEFAULT '',
    impact_hypothesis TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'proposed'
                      CHECK (status IN ('proposed','static_supported','refuted','dynamic_confirmed','dynamic_refuted','needs_info','duplicate')),
    confidence        TEXT NOT NULL DEFAULT '',
    static_evidence   TEXT NOT NULL DEFAULT '',
    dynamic_evidence  TEXT NOT NULL DEFAULT '',
    proposed_test     TEXT NOT NULL DEFAULT '',
    extra             JSONB NOT NULL DEFAULT '{}',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_analysis_hypotheses_task ON analysis_hypotheses(task_id, status);
CREATE INDEX IF NOT EXISTS idx_analysis_hypotheses_component ON analysis_hypotheses(component_id);

-- Verifiable evidence: PoC files, debugger logs, crash dumps, pcaps, IDBs...
CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    hypothesis_id   BIGINT REFERENCES analysis_hypotheses(id) ON DELETE SET NULL,
    kind            TEXT NOT NULL,
    path            TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    size            BIGINT NOT NULL DEFAULT 0,
    description     TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL DEFAULT '',
    verified        BOOLEAN NOT NULL DEFAULT false,
    verified_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_evidence_artifacts_task ON evidence_artifacts(task_id, kind);
CREATE INDEX IF NOT EXISTS idx_evidence_artifacts_finding ON evidence_artifacts(finding_node_id);
CREATE INDEX IF NOT EXISTS idx_evidence_artifacts_hypothesis ON evidence_artifacts(hypothesis_id);

-- Local (host) scope: the ICS equivalent of the network asset scope.
CREATE TABLE IF NOT EXISTS task_local_scope (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    value      TEXT NOT NULL,
    source     TEXT NOT NULL DEFAULT 'resolver'
               CHECK (source IN ('resolver','user','agent','system')),
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_task_local_scope_task ON task_local_scope(task_id);

-- Attachments indexed by the resolver (read-only inputs, never executed).
CREATE TABLE IF NOT EXISTS task_attachments (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    sha256      TEXT NOT NULL DEFAULT '',
    size        BIGINT NOT NULL DEFAULT 0,
    kind        TEXT NOT NULL DEFAULT 'other',
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, path)
);

-- Latest probe result for each analysis capability. The catalog itself is
-- code/config-owned; this table is only the observed state.
CREATE TABLE IF NOT EXISTS analysis_tool_status (
    tool_key      TEXT PRIMARY KEY,
    status        TEXT NOT NULL DEFAULT 'unknown',
    version       TEXT NOT NULL DEFAULT '',
    path          TEXT NOT NULL DEFAULT '',
    detail        TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL DEFAULT 'probe'
                  CHECK (source IN ('probe','manual')),
    last_probe_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Finding extension: link to the software component/hypothesis and record how
-- the proof was obtained. Existing network findings keep empty values.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS component_id BIGINT REFERENCES software_components(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS hypothesis_id BIGINT REFERENCES analysis_hypotheses(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS proof_basis TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ics_consequence TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_findings_component ON findings(component_id);
CREATE INDEX IF NOT EXISTS idx_findings_hypothesis ON findings(hypothesis_id);
