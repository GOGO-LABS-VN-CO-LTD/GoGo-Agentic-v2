-- Only trusted verifier evidence ingestion can append check receipts.
CREATE TABLE v2.g5_verification_receipts (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  check_id v2.id NOT NULL,
  exact_revision v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id,goal_id,plan_id,task_id,run_id,check_id,exact_revision),
  FOREIGN KEY (scope_id,goal_id,plan_id,task_id,run_id) REFERENCES v2.executions,
  CHECK (body->>'verificationCheckId' IS NOT DISTINCT FROM check_id::text),
  CHECK (body->>'exactRevision' IS NOT DISTINCT FROM exact_revision::text),
  CHECK (v2.json_scope(body#>'{path,scope}') IS NOT DISTINCT FROM scope_id
    AND body#>>'{path,goalId}' IS NOT DISTINCT FROM goal_id::text
    AND body#>>'{path,planId}' IS NOT DISTINCT FROM plan_id::text
    AND body#>>'{path,taskId}' IS NOT DISTINCT FROM task_id::text
    AND body#>>'{path,executionRunId}' IS NOT DISTINCT FROM run_id::text)
);

ALTER TABLE v2.g5_verification_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_verification_receipts FORCE ROW LEVEL SECURITY;

CREATE POLICY g5_verification_read ON v2.g5_verification_receipts FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'dispatch') AND v2.setting('purpose')='execution'
    AND EXISTS (SELECT 1 FROM v2.executions e
      WHERE (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=
        (g5_verification_receipts.scope_id,g5_verification_receipts.goal_id,g5_verification_receipts.plan_id,
         g5_verification_receipts.task_id,g5_verification_receipts.run_id)));
CREATE POLICY g5_verification_ingest ON v2.g5_verification_receipts FOR INSERT TO v2_provision WITH CHECK (true);

GRANT SELECT ON v2.g5_verification_receipts TO v2_app;
GRANT INSERT ON v2.g5_verification_receipts TO v2_provision;
