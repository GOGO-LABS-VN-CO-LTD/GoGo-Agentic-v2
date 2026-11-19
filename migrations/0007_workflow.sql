ALTER TABLE v2.goal_heads
  ADD COLUMN workflow_key v2.digest UNIQUE,
  ADD COLUMN workflow_lineage uuid,
  ADD COLUMN workflow_sequence v2.counter NOT NULL DEFAULT 0,
  ADD COLUMN workflow_token v2.digest,
  ADD COLUMN workflow_phase text,
  ADD COLUMN workflow_wait jsonb,
  ADD COLUMN workflow_approval_requested boolean NOT NULL DEFAULT false,
  ADD COLUMN workflow_wake_sequence v2.counter NOT NULL DEFAULT 0,
  ADD COLUMN workflow_needs_reconciliation boolean NOT NULL DEFAULT false,
  ADD COLUMN workflow_terminal_pending boolean NOT NULL DEFAULT false,
  ADD COLUMN workflow_fenced boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT workflow_projection_consistent CHECK (
    (workflow_sequence = 0 AND workflow_token IS NULL AND workflow_phase IS NULL)
    OR (workflow_sequence > 0 AND workflow_token IS NOT NULL AND workflow_phase IS NOT NULL)
  ),
  ADD CONSTRAINT workflow_projection_not_ahead CHECK (workflow_sequence <= sequence),
  ADD CONSTRAINT workflow_fence_closes_admission CHECK (NOT workflow_fenced OR NOT admission_open);

-- Fence pre-workflow Goals until Temporal processes their persisted commands.
ALTER TABLE v2.goal_heads NO FORCE ROW LEVEL SECURITY;
UPDATE v2.goal_heads SET admission_open = false WHERE admission_open;
ALTER TABLE v2.goal_heads FORCE ROW LEVEL SECURITY;

GRANT UPDATE (workflow_key, workflow_lineage, workflow_sequence, workflow_token, workflow_phase, workflow_fenced,
  workflow_wait, workflow_approval_requested, workflow_wake_sequence, workflow_needs_reconciliation, workflow_terminal_pending)
  ON v2.goal_heads TO v2_app;

ALTER TABLE v2.outbox ADD COLUMN workflow_control jsonb;

-- Keep the ordered transition receipt separate from the ingress/delivery acknowledgement.
CREATE TABLE v2.workflow_steps (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  lineage uuid NOT NULL,
  token v2.digest NOT NULL,
  fingerprint v2.digest NOT NULL,
  phase text NOT NULL,
  wait jsonb,
  approval_requested boolean NOT NULL,
  PRIMARY KEY (scope_id, goal_id, sequence),
  FOREIGN KEY (scope_id, goal_id, sequence) REFERENCES v2.outbox
);
ALTER TABLE v2.workflow_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.workflow_steps FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_step_read ON v2.workflow_steps FOR SELECT TO v2_app USING (v2.owned(scope_id, 'command'));
CREATE POLICY workflow_step_append ON v2.workflow_steps FOR INSERT TO v2_app WITH CHECK (v2.owned(scope_id, 'command'));
GRANT SELECT, INSERT ON v2.workflow_steps TO v2_app;

-- A lost heartbeat does not release a live process's slot. The partial unique
-- index serializes claims across scopes and worker processes on this cluster.
CREATE TABLE v2.reasoning_segments (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  status text NOT NULL CHECK (status IN ('running', 'complete', 'reconciled')),
  PRIMARY KEY (scope_id, goal_id, sequence),
  FOREIGN KEY (scope_id, goal_id, sequence) REFERENCES v2.workflow_steps
);
CREATE UNIQUE INDEX one_live_reasoning_segment ON v2.reasoning_segments ((true)) WHERE status = 'running';
ALTER TABLE v2.reasoning_segments ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.reasoning_segments FORCE ROW LEVEL SECURITY;
CREATE POLICY reasoning_scope ON v2.reasoning_segments TO v2_app
  USING (v2.owned(scope_id, 'command')) WITH CHECK (v2.owned(scope_id, 'command'));
GRANT SELECT, INSERT, UPDATE (status) ON v2.reasoning_segments TO v2_app;

-- Close restored application admission before the independent denial gate reopens.
-- The definer is the G1 migration owner. The recovery login receives only EXECUTE.
CREATE POLICY restore_goal_admission ON v2.goal_heads TO v2_owner USING (
  EXISTS (SELECT 1 FROM v2.recovery_gate WHERE singleton AND NOT is_open AND restore_required)
) WITH CHECK (
  EXISTS (SELECT 1 FROM v2.recovery_gate WHERE singleton AND NOT is_open AND restore_required)
);
CREATE FUNCTION v2.close_restored_goal_admission() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,v2 AS $$
  UPDATE v2.goal_heads SET admission_open=false, workflow_needs_reconciliation=true WHERE admission_open
$$;
REVOKE ALL ON FUNCTION v2.close_restored_goal_admission() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.close_restored_goal_admission() TO v2_recovery;
