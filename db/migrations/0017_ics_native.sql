-- ICS-native platform.
--
-- ICS is no longer a task "kind" alongside network penetration testing: every
-- new task is an ICS analysis task. The task_kind column is kept for historical
-- rows only; its default is now 'ics' and the application never branches on it.

ALTER TABLE tasks ALTER COLUMN task_kind SET DEFAULT 'ics';

-- Free-form operator input: a natural-language target (a product name, an
-- install path, a file, or a description) and the concrete goals to achieve.
-- software_name/notes are kept for backwards compatibility and still populated.
ALTER TABLE task_ics ADD COLUMN IF NOT EXISTS target_text TEXT NOT NULL DEFAULT '';
ALTER TABLE task_ics ADD COLUMN IF NOT EXISTS goals_text  TEXT NOT NULL DEFAULT '';

UPDATE task_ics SET target_text = software_name
 WHERE target_text = '' AND software_name <> '';
UPDATE task_ics ti SET goals_text = t.goal
  FROM tasks t
 WHERE ti.task_id = t.id AND ti.goals_text = '' AND COALESCE(t.goal, '') <> '';

-- The workflow gained a fuzz stage (fuzzing can be the first discovery method,
-- not only a validation step).
ALTER TABLE task_ics DROP CONSTRAINT IF EXISTS task_ics_stage_check;
ALTER TABLE task_ics ADD CONSTRAINT task_ics_stage_check
    CHECK (stage IN ('resolve','surface','recon','static','fuzz','dynamic','impact','verify','report','done'));

-- Code-level assets: functions / basic blocks / handlers discovered inside a
-- component. This is the third level of the analysis asset hierarchy:
-- target → component (exe/dll/service) → function/code block.
CREATE TABLE IF NOT EXISTS software_functions (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    component_id BIGINT NOT NULL REFERENCES software_components(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    rva          TEXT NOT NULL DEFAULT '',
    address      TEXT NOT NULL DEFAULT '',
    size         BIGINT NOT NULL DEFAULT 0,
    signature    TEXT NOT NULL DEFAULT '',
    purpose      TEXT NOT NULL DEFAULT '',
    origin       TEXT NOT NULL DEFAULT 'static'
                 CHECK (origin IN ('resolver','recon','static','fuzz','dynamic','manual')),
    status       TEXT NOT NULL DEFAULT 'identified'
                 CHECK (status IN ('identified','analyzed','fuzz_target','fuzz_done','excluded')),
    extra        JSONB NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, component_id, name, rva)
);
CREATE INDEX IF NOT EXISTS idx_software_functions_task ON software_functions(task_id, status);
CREATE INDEX IF NOT EXISTS idx_software_functions_component ON software_functions(component_id);

-- Fuzz campaigns are long-running discovery activities. Recording them lets the
-- planner see what is already being fuzzed and keeps fuzz from crowding out
-- short static analysis work.
CREATE TABLE IF NOT EXISTS fuzz_campaigns (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    component_id BIGINT REFERENCES software_components(id) ON DELETE SET NULL,
    function_id  BIGINT REFERENCES software_functions(id) ON DELETE SET NULL,
    name         TEXT NOT NULL,
    target_path  TEXT NOT NULL DEFAULT '',
    harness_path TEXT NOT NULL DEFAULT '',
    corpus_dir   TEXT NOT NULL DEFAULT '',
    run_args     TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'planned'
                 CHECK (status IN ('planned','running','stopped','crashed','failed','done')),
    crashes      INTEGER NOT NULL DEFAULT 0,
    artifact_id  BIGINT REFERENCES evidence_artifacts(id) ON DELETE SET NULL,
    detail       TEXT NOT NULL DEFAULT '',
    started_at   TIMESTAMPTZ,
    ended_at     TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, name)
);
CREATE INDEX IF NOT EXISTS idx_fuzz_campaigns_task ON fuzz_campaigns(task_id, status);

-- Hypotheses now record where the clue came from (static analysis, fuzzing,
-- dynamic observation) and optionally the function asset they belong to.
ALTER TABLE analysis_hypotheses ADD COLUMN IF NOT EXISTS function_id BIGINT REFERENCES software_functions(id) ON DELETE SET NULL;
ALTER TABLE analysis_hypotheses ADD COLUMN IF NOT EXISTS origin TEXT NOT NULL DEFAULT 'static';
ALTER TABLE analysis_hypotheses DROP CONSTRAINT IF EXISTS analysis_hypotheses_origin_check;
ALTER TABLE analysis_hypotheses ADD CONSTRAINT analysis_hypotheses_origin_check
    CHECK (origin IN ('static','fuzz','dynamic','manual','recon'));
CREATE INDEX IF NOT EXISTS idx_analysis_hypotheses_function ON analysis_hypotheses(function_id);
