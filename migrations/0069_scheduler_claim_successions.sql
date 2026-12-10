-- Receipts are append-only. One predecessor has at most one successor, even
-- if workers retry with different command IDs after losing the response.
-- G5 uses the commissioned goal.read grant for Owner review. The Goal CLI
-- continues to use a planning grant with the same Owner and environment fence.
CREATE OR REPLACE FUNCTION v2.run_checkpoint_owner(target_scope text, target_goal text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2 AS $$
  SELECT v2.owned(target_scope, 'goal_read')
    AND target_goal = v2.setting('checkpoint_goal')
    AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'cli'
    AND v2.setting('purpose') IN ('planning', 'owner-review')
    AND EXISTS (
      SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id) = (target_scope,target_goal)
        AND (g.owner_actor,g.owner_id) = (v2.setting('actor'),v2.setting('principal'))
        AND g.body->>'environmentId' = v2.setting('environment')
    )
$$;

CREATE TABLE v2.scheduler_claim_successions (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  predecessor_request_id v2.id NOT NULL,
  successor_request_id v2.id NOT NULL,
  checkpoint_digest v2.digest NOT NULL,
  generation v2.counter NOT NULL,
  logical_run_id v2.id NOT NULL,
  request_revision v2.counter NOT NULL CHECK (request_revision > 0),
  command_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id,predecessor_request_id),
  UNIQUE (scope_id,successor_request_id),
  UNIQUE (scope_id,command_id),
  CHECK (predecessor_request_id <> successor_request_id),
  FOREIGN KEY (scope_id,goal_id,plan_id,task_id,predecessor_request_id) REFERENCES v2.scheduler_claims,
  FOREIGN KEY (scope_id,goal_id,plan_id,task_id,successor_request_id) REFERENCES v2.scheduler_claims,
  FOREIGN KEY (scope_id,goal_id,checkpoint_digest) REFERENCES v2.run_checkpoints(scope_id,goal_id,manifest_digest),
  FOREIGN KEY (scope_id,principal_id,actor_id) REFERENCES v2.memberships(scope_id,principal_id,actor_id)
);

ALTER TABLE v2.scheduler_claim_successions ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.scheduler_claim_successions FORCE ROW LEVEL SECURITY;
CREATE FUNCTION v2.claim_successor_dispatch(target_scope text, target_goal v2.id) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT v2.owned(target_scope,'dispatch')
    AND v2.setting('role')='service' AND v2.setting('channel')='worker' AND v2.setting('purpose')='dispatch'
    AND EXISTS (SELECT 1 FROM v2.goals WHERE (scope_id,goal_id)=(target_scope,target_goal)
      AND body->>'environmentId'=v2.setting('environment'))
$$;
REVOKE ALL ON FUNCTION v2.claim_successor_dispatch(text,v2.id) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claim_successor_dispatch(text,v2.id) TO v2_app;

CREATE POLICY claim_successor_read ON v2.scheduler_claim_successions FOR SELECT TO v2_app
  USING (v2.claim_successor_dispatch(scope_id,goal_id));
CREATE POLICY claim_successor_append ON v2.scheduler_claim_successions FOR INSERT TO v2_app WITH CHECK (
  v2.claim_successor_dispatch(scope_id,goal_id)
  AND (actor_id,principal_id)=(v2.setting('actor'),v2.setting('principal'))
  AND EXISTS (
    SELECT 1 FROM v2.scheduler_claims p JOIN v2.scheduler_claims s
      USING (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id)
    JOIN v2.run_checkpoints c USING (scope_id,goal_id)
    WHERE (p.scope_id,p.goal_id,p.request_id,s.request_id,c.manifest_digest)=
      (scheduler_claim_successions.scope_id,scheduler_claim_successions.goal_id,
        predecessor_request_id,successor_request_id,checkpoint_digest)
      AND p.disposition='abandoned' AND s.disposition='active'
      AND c.manifest->>'claimRequestId'=p.request_id
      AND c.manifest->>'approvalId'=p.approval_id
      AND c.manifest->>'planDigest'=p.plan_digest
      AND c.manifest->>'logicalRunId'=logical_run_id
      AND c.manifest->>'requestRevision'=request_revision::text
  )
);
GRANT SELECT ON v2.scheduler_claim_successions TO v2_app;
GRANT INSERT (scope_id,goal_id,plan_id,task_id,predecessor_request_id,successor_request_id,checkpoint_digest,generation,
  command_id,logical_run_id,request_revision,actor_id,principal_id) ON v2.scheduler_claim_successions TO v2_app;

CREATE POLICY claim_successor_checkpoint_read ON v2.run_checkpoints FOR SELECT TO v2_app
  USING (goal_id=v2.setting('checkpoint_goal') AND v2.claim_successor_dispatch(scope_id,goal_id));
CREATE POLICY claim_successor_checkpoint_receipt_read ON v2.run_checkpoint_outbox FOR SELECT TO v2_app
  USING (goal_id=v2.setting('checkpoint_goal') AND v2.claim_successor_dispatch(scope_id,goal_id));
CREATE POLICY claim_successor_binding_read ON v2.request_bindings FOR SELECT TO v2_app
  USING (goal_id=v2.setting('checkpoint_goal') AND v2.claim_successor_dispatch(scope_id,goal_id));
CREATE POLICY claim_successor_revision_read ON v2.request_revisions FOR SELECT TO v2_app USING (EXISTS (
  SELECT 1 FROM v2.request_bindings b WHERE (b.environment_id,b.scope_id,b.request_namespace,b.request_id)=
    (request_revisions.environment_id,request_revisions.scope_id,request_revisions.request_namespace,request_revisions.request_id)
    AND b.goal_id=v2.setting('checkpoint_goal') AND v2.claim_successor_dispatch(b.scope_id,b.goal_id)
));
CREATE POLICY claim_successor_cancel_read ON v2.g5_attempt_cancellations FOR SELECT TO v2_app
  USING (v2.claim_successor_dispatch(scope_id,goal_id));
