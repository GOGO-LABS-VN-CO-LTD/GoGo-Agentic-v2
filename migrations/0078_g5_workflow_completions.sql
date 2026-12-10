CREATE TABLE v2.g5_workflow_completions (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  workflow_key v2.digest NOT NULL,
  lineage uuid NOT NULL,
  sequence bigint NOT NULL CHECK (sequence > 0),
  run_id uuid NOT NULL,
  PRIMARY KEY (scope_id,goal_id,workflow_key,lineage,sequence),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals (scope_id,goal_id)
);

ALTER TABLE v2.g5_workflow_completions ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_workflow_completions FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON v2.g5_workflow_completions TO v2_app;

CREATE POLICY g5_workflow_completion_owner ON v2.g5_workflow_completions TO v2_app USING (
  v2.owned(scope_id,'command') AND v2.setting('role')='owner'
  AND v2.setting('channel')='cli' AND v2.setting('purpose')='command'
  AND EXISTS (SELECT 1 FROM v2.goals g
    WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)=
      (g5_workflow_completions.scope_id,g5_workflow_completions.goal_id,v2.setting('actor'),v2.setting('principal'))
      AND g.body->>'environmentId'=v2.setting('environment'))
);
CREATE POLICY g5_workflow_completion_control ON v2.g5_workflow_completions AS RESTRICTIVE
  FOR INSERT TO v2_app WITH CHECK (
    session_user='g5_control' AND EXISTS (SELECT 1 FROM v2.goal_heads h
      WHERE (h.scope_id,h.goal_id,h.workflow_key,h.workflow_lineage,h.workflow_sequence)=
        (g5_workflow_completions.scope_id,g5_workflow_completions.goal_id,
         g5_workflow_completions.workflow_key,g5_workflow_completions.lineage,g5_workflow_completions.sequence)
        AND h.workflow_phase='completed')
  );
