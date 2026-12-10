-- Keep the 0060 publish delivery identity and its historical receipts. The
-- logical push and pull effects survive replacement of the delivery attempt.
CREATE TABLE v2.g5_logical_publish_effects (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  logical_run_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  effect_kind text NOT NULL CHECK (effect_kind IN ('push','pull')),
  target_digest v2.digest NOT NULL,
  intent_digest v2.digest NOT NULL,
  PRIMARY KEY (scope_id, goal_id, logical_run_id, task_id, effect_kind, target_digest),
  UNIQUE (scope_id, goal_id, logical_run_id, task_id, effect_kind, target_digest, intent_digest),
  FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals
);

CREATE TABLE v2.g5_publish_effect_deliveries (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  logical_run_id v2.id NOT NULL,
  effect_kind text NOT NULL,
  target_digest v2.digest NOT NULL,
  intent_digest v2.digest NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id, effect_kind),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id) REFERENCES v2.delivery_attempts,
  FOREIGN KEY (scope_id, goal_id, logical_run_id, task_id, effect_kind, target_digest, intent_digest)
    REFERENCES v2.g5_logical_publish_effects (scope_id,goal_id,logical_run_id,task_id,effect_kind,target_digest,intent_digest)
);

CREATE TABLE v2.g5_publish_effect_dispatches (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  effect_kind text NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id, effect_kind),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id, effect_kind)
    REFERENCES v2.g5_publish_effect_deliveries
);

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['g5_logical_publish_effects','g5_publish_effect_deliveries','g5_publish_effect_dispatches']
  LOOP
    EXECUTE format('ALTER TABLE v2.%I ENABLE ROW LEVEL SECURITY', relation);
    EXECUTE format('ALTER TABLE v2.%I FORCE ROW LEVEL SECURITY', relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_app', relation);
    EXECUTE format('CREATE POLICY scope_read ON v2.%I FOR SELECT TO v2_app USING (
      v2.owned(scope_id,''dispatch'') AND v2.setting(''purpose'')=''execution'')', relation);
    EXECUTE format('CREATE POLICY scope_append ON v2.%I FOR INSERT TO v2_app WITH CHECK (
      v2.owned(scope_id,''dispatch'') AND v2.setting(''purpose'')=''execution''
      AND v2.setting(''role'')=''service'' AND v2.setting(''channel'')=''worker'')', relation);
  END LOOP;
END
$$;

-- An absence is issued by the independent reader only after checking host
-- custody. The scheduler must still check every durable delivery under lock.
CREATE TABLE v2.g5_publish_absences (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  request_id v2.id NOT NULL,
  request_digest v2.digest NOT NULL,
  attempt_id v2.id NOT NULL,
  local_intent v2.digest NOT NULL,
  logical_intent v2.digest NOT NULL,
  observation_digest v2.digest NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, request_id),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, request_id) REFERENCES v2.scheduler_claims
);
ALTER TABLE v2.g5_publish_absences ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_publish_absences FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON v2.g5_publish_absences TO v2_app;
CREATE POLICY publish_absence_read ON v2.g5_publish_absences FOR SELECT TO v2_app,v2_owner
  USING (v2.owned(scope_id,'dispatch') AND v2.setting('role')='service'
    AND v2.setting('channel')='worker' AND v2.setting('purpose') IN ('dispatch','execution'));
CREATE POLICY publish_absence_checkpoint_read ON v2.g5_publish_absences FOR SELECT TO v2_app
  USING (v2.run_checkpoint_owner(scope_id,goal_id));
CREATE POLICY publish_absence_write ON v2.g5_publish_absences FOR INSERT TO v2_app
  WITH CHECK (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
    AND v2.owned(scope_id,'dispatch') AND v2.setting('role')='service'
    AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution');

-- A push already verified by the independent reader can be inherited by a
-- successor after the predecessor stops. The predecessor keeps its receipts.
CREATE TABLE v2.g5_publish_pull_successors (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  request_id v2.id NOT NULL,
  request_digest v2.digest NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  logical_intent v2.digest NOT NULL,
  head_sha text NOT NULL CHECK (head_sha ~ '^[a-f0-9]{40}$'),
  PRIMARY KEY (scope_id,goal_id,plan_id,task_id,request_id),
  FOREIGN KEY (scope_id,goal_id,plan_id,task_id,request_id) REFERENCES v2.scheduler_claims,
  FOREIGN KEY (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id) REFERENCES v2.g5_publish_dispatches
);

-- The action identifies the logical repository/ref within the task, even
-- when SQLite prepare never acquired a PostgreSQL delivery.
CREATE TABLE v2.g5_publish_quarantines (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  evidence_digest v2.digest NOT NULL,
  -- A later conflict with different evidence is a new quarantine.
  PRIMARY KEY (scope_id,goal_id,task_id,action_id,evidence_digest),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals
);

CREATE TABLE v2.g5_publish_adopted_receipts (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  receipt_digest v2.digest NOT NULL,
  receipt jsonb NOT NULL,
  PRIMARY KEY (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id),
  FOREIGN KEY (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id) REFERENCES v2.g5_publish_dispatches
);

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['g5_publish_pull_successors','g5_publish_quarantines','g5_publish_adopted_receipts']
  LOOP
    EXECUTE format('ALTER TABLE v2.%I ENABLE ROW LEVEL SECURITY', relation);
    EXECUTE format('ALTER TABLE v2.%I FORCE ROW LEVEL SECURITY', relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_app', relation);
    EXECUTE format('CREATE POLICY recovery_read ON v2.%I FOR SELECT TO v2_app,v2_owner USING (
      v2.owned(scope_id,''dispatch'') AND v2.setting(''role'')=''service'' AND v2.setting(''channel'')=''worker''
      AND v2.setting(''purpose'') IN (''dispatch'',''execution''))', relation);
    EXECUTE format('CREATE POLICY recovery_append ON v2.%I FOR INSERT TO v2_app WITH CHECK (
      session_user=''g5_control'' AND pg_has_role(session_user,''v2_runtime_admin'',''SET'')
      AND v2.owned(scope_id,''dispatch'') AND v2.setting(''role'')=''service''
      AND v2.setting(''channel'')=''worker'' AND v2.setting(''purpose'')=''execution'')', relation);
  END LOOP;
END
$$;
CREATE POLICY pull_successor_checkpoint_read ON v2.g5_publish_pull_successors FOR SELECT TO v2_app
  USING (v2.run_checkpoint_owner(scope_id,goal_id));

CREATE POLICY pull_successor_owner_disposition_read ON v2.g5_publish_pull_successors FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli'
    AND v2.setting('purpose')='execution' AND EXISTS (SELECT 1 FROM v2.goals g
      WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)=
        (g5_publish_pull_successors.scope_id,g5_publish_pull_successors.goal_id,v2.setting('actor'),v2.setting('principal'))));

-- The Owner reads quarantines of exactly its own Goal, to resolve them and
-- for the terminal disposition check.
CREATE POLICY quarantine_owner_disposition_read ON v2.g5_publish_quarantines FOR SELECT TO v2_app,v2_owner
  USING (v2.owned(scope_id,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli'
    AND v2.setting('purpose')='execution' AND EXISTS (SELECT 1 FROM v2.goals g
      WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)=
        (g5_publish_quarantines.scope_id,g5_publish_quarantines.goal_id,v2.setting('actor'),v2.setting('principal'))));

-- An Owner decision closes one quarantine. Rows are append-only. A quarantine
-- is open while no resolution names its evidence. A rejection may follow an
-- adoption that reconciliation could not confirm. Nothing follows a rejection.
CREATE TABLE v2.g5_publish_quarantine_resolutions (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  evidence_digest v2.digest NOT NULL,
  disposition text NOT NULL CHECK (disposition IN ('adopt','reject')),
  command_id v2.id NOT NULL,
  reason_digest v2.digest NOT NULL,
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 512),
  readback_digest v2.digest,
  receipt_digest v2.digest,
  actor_id text NOT NULL,
  principal_id text NOT NULL,
  grant_id v2.id NOT NULL,
  grant_revision v2.counter NOT NULL,
  grant_epoch v2.counter NOT NULL,
  resolved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id,goal_id,task_id,action_id,evidence_digest,disposition),
  UNIQUE (scope_id,goal_id,command_id),
  FOREIGN KEY (scope_id,goal_id,task_id,action_id,evidence_digest) REFERENCES v2.g5_publish_quarantines,
  -- Only an adoption carries the readback that proved the remote effect.
  CHECK ((disposition='adopt') = (readback_digest IS NOT NULL AND receipt_digest IS NOT NULL)),
  CHECK ((readback_digest IS NULL) = (receipt_digest IS NULL))
);
ALTER TABLE v2.g5_publish_quarantine_resolutions ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_publish_quarantine_resolutions FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON v2.g5_publish_quarantine_resolutions TO v2_app;
-- Every reader of a quarantine can read its resolution. A hidden resolution leaves the quarantine open.
CREATE POLICY recovery_read ON v2.g5_publish_quarantine_resolutions FOR SELECT TO v2_app,v2_owner USING (
  v2.owned(scope_id,'dispatch') AND v2.setting('role')='service' AND v2.setting('channel')='worker'
  AND v2.setting('purpose') IN ('dispatch','execution'));
CREATE POLICY quarantine_resolution_owner_read ON v2.g5_publish_quarantine_resolutions FOR SELECT TO v2_app,v2_owner
  USING (v2.owned(scope_id,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli'
    AND v2.setting('purpose')='execution' AND EXISTS (SELECT 1 FROM v2.goals g
      WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)=
        (g5_publish_quarantine_resolutions.scope_id,g5_publish_quarantine_resolutions.goal_id,v2.setting('actor'),v2.setting('principal'))));
CREATE POLICY quarantine_resolution_owner_insert ON v2.g5_publish_quarantine_resolutions FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli'
    AND v2.setting('purpose')='execution' AND (actor_id,principal_id)=(v2.setting('actor'),v2.setting('principal'))
    AND EXISTS (SELECT 1 FROM v2.goals g
      WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)=
        (g5_publish_quarantine_resolutions.scope_id,g5_publish_quarantine_resolutions.goal_id,v2.setting('actor'),v2.setting('principal')))
    AND EXISTS (SELECT 1 FROM v2.policy_caller_grants(scope_id, grant_id, grant_revision, grant_epoch,
      'goal', goal_id, 'goal.control.owner')));

-- Only the trusted control reader may re-attest legacy inventory. The caller
-- verifies the stopped inventory and rechecks SQLite under the Goal/lease lock.
CREATE FUNCTION v2.attest_g5_inventory_stop(target_scope text, target_goal v2.id, target_request v2.id,
  target_digest v2.digest, verified_stop v2.digest)
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT encode(v2_stop_crypto.hmac(
    convert_to('g5-scheduler-stop-v1:' || a.environment_id || ':' || c.request_digest || ':' || verified_stop,'UTF8'),
    a.secret,'sha256'),'hex')
  FROM v2.g5_stop_authority a
  JOIN v2.scheduler_claims c ON (c.scope_id,c.goal_id,c.request_id,c.request_digest)=
    (target_scope,target_goal,target_request,target_digest)
  JOIN v2.leases l ON (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch,l.worktree_id,l.launch_intent)=
    (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.lease_id,c.lease_epoch,c.worktree_id,c.attempt_id)
  WHERE session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
    AND v2.owned(target_scope,'dispatch') AND v2.setting('role')='service' AND v2.setting('channel')='worker'
    AND v2.setting('purpose')='execution' AND c.session_id=v2.setting('session') AND c.disposition='leased'
    AND a.environment_id=v2.setting('environment') AND l.state='released' AND l.launch_started
    AND l.xmin=pg_current_xact_id()::xid;
$$;
REVOKE ALL ON FUNCTION v2.attest_g5_inventory_stop(text,v2.id,v2.id,v2.digest,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.attest_g5_inventory_stop(text,v2.id,v2.id,v2.digest,v2.digest) TO v2_app;

ALTER TABLE v2.scheduler_claims DROP CONSTRAINT scheduler_claim_disposition,
  ADD CONSTRAINT scheduler_claim_disposition CHECK (
    disposition IN ('active','abandoned','leased','cancelled','released','superseded','succeeded','stopped_for_successor')
    AND num_nonnulls(run_id,attempt_id,session_id,lease_id,lease_epoch,worktree_id,request_digest) =
      CASE WHEN run_id IS NULL THEN 0 ELSE 7 END
    AND (run_id IS NOT NULL OR disposition NOT IN ('leased','cancelled','released','succeeded','stopped_for_successor'))
    AND (run_id IS NULL OR disposition NOT IN ('active','abandoned','superseded'))
    AND (verified_stop_digest IS NULL OR run_id IS NOT NULL)
    AND (completion IS NOT NULL) = (disposition='succeeded')
    AND (disposition NOT IN ('succeeded','stopped_for_successor') OR verified_stop_digest IS NOT NULL)
  );
DROP INDEX v2.scheduler_claims_active_task;
CREATE UNIQUE INDEX scheduler_claims_active_task ON v2.scheduler_claims (scope_id,goal_id,plan_id,task_id)
  WHERE disposition NOT IN ('abandoned','stopped_for_successor');

ALTER TABLE v2.scheduler_claim_successions ADD COLUMN successor_lease_epoch v2.counter
  CHECK (successor_lease_epoch > 0);
GRANT INSERT (successor_lease_epoch) ON v2.scheduler_claim_successions TO v2_app;
ALTER POLICY claim_successor_append ON v2.scheduler_claim_successions WITH CHECK (
  v2.claim_successor_dispatch(scope_id,goal_id)
  AND (actor_id,principal_id)=(v2.setting('actor'),v2.setting('principal'))
  AND EXISTS (
    SELECT 1 FROM v2.scheduler_claims p JOIN v2.scheduler_claims s
      USING (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id)
    JOIN v2.run_checkpoints c USING (scope_id,goal_id)
    WHERE (p.scope_id,p.goal_id,p.request_id,s.request_id,c.manifest_digest)=
      (scheduler_claim_successions.scope_id,scheduler_claim_successions.goal_id,
        predecessor_request_id,successor_request_id,checkpoint_digest)
      AND ((p.disposition='abandoned' AND successor_lease_epoch IS NULL)
        OR (p.disposition='stopped_for_successor' AND successor_lease_epoch > p.lease_epoch))
      AND s.disposition='active'
      AND c.manifest->>'claimRequestId'=p.request_id
      AND c.manifest->>'approvalId'=p.approval_id AND c.manifest->>'planDigest'=p.plan_digest
      AND c.manifest->>'logicalRunId'=logical_run_id AND c.manifest->>'requestRevision'=request_revision::text
  )
);
CREATE POLICY claim_successor_execution_read ON v2.scheduler_claim_successions FOR SELECT TO v2_app,v2_owner
  USING (v2.owned(scope_id,'dispatch') AND v2.setting('role')='service'
    AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution');

CREATE POLICY claim_successor_owner_execution_read ON v2.scheduler_claim_successions FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli'
    AND v2.setting('purpose')='execution' AND EXISTS (SELECT 1 FROM v2.goals g
      WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)=
        (scheduler_claim_successions.scope_id,scheduler_claim_successions.goal_id,v2.setting('actor'),v2.setting('principal'))));

CREATE FUNCTION v2.reassign_stopped_claim(target_scope text, target_goal v2.id, target_plan v2.id, target_task v2.id,
  target_plan_digest v2.digest, target_scope_epoch v2.counter, target_approval v2.id, predecessor v2.id, successor v2.id)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  claim v2.scheduler_claims%ROWTYPE;
  next_epoch bigint;
BEGIN
  IF (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
      AND v2.owned(target_scope,'dispatch') AND v2.setting('role')='service'
      AND v2.setting('channel')='worker' AND v2.setting('purpose')='dispatch'
      AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))) IS NOT TRUE THEN
    RAISE EXCEPTION 'scheduler_resume_denied' USING ERRCODE='42501';
  END IF;

  PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id,h.plan_id,h.scope_epoch)=
      (target_scope,target_goal,target_plan,target_scope_epoch)
    AND h.admission_open AND h.workflow_phase='executing' AND h.sequence=h.workflow_sequence
    AND NOT h.workflow_fenced AND NOT h.workflow_needs_reconciliation AND NOT h.workflow_terminal_pending
    AND h.recovery_readback IS NULL AND COALESCE(h.workflow_resume_sequence,0)<=h.workflow_sequence
  FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;

  SELECT c.* INTO claim FROM v2.scheduler_claims c
  WHERE (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.plan_digest,c.scope_epoch,c.approval_id,c.request_id)=
    (target_scope,target_goal,target_plan,target_task,target_plan_digest,target_scope_epoch,target_approval,predecessor)
    AND c.disposition='leased' AND c.verified_stop_digest IS NOT NULL AND c.session_id=v2.setting('session')
  FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;

  PERFORM 1 FROM v2.leases l WHERE
    (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch,l.worktree_id,l.launch_intent)=
    (claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id,claim.run_id,claim.lease_id,claim.lease_epoch,claim.worktree_id,claim.attempt_id)
    AND l.state='released' AND l.launch_started FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;

  IF NOT EXISTS (SELECT 1 FROM v2.g5_publish_absences a WHERE
    (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.request_id,a.request_digest,a.attempt_id)=
    (claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id,claim.request_id,claim.request_digest,claim.attempt_id)
    UNION ALL SELECT 1 FROM v2.g5_publish_pull_successors p WHERE
    (p.scope_id,p.goal_id,p.plan_id,p.task_id,p.request_id,p.request_digest,p.attempt_id)=
    (claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id,claim.request_id,claim.request_digest,claim.attempt_id))
    OR EXISTS (SELECT 1 FROM v2.g5_publish_quarantines q WHERE (q.scope_id,q.goal_id,q.task_id)=
      (claim.scope_id,claim.goal_id,claim.task_id) AND NOT EXISTS (
        SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
        WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest)=
          (q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest)))
    OR EXISTS (SELECT 1 FROM v2.task_fences f WHERE (f.scope_id,f.goal_id,f.plan_id,f.task_id)=
      (claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id))
    OR EXISTS (SELECT 1 FROM v2.g5_attempt_cancellations x WHERE (x.scope_id,x.goal_id,x.plan_id,x.task_id,x.attempt_id)=
      (claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id,claim.attempt_id))
    OR (SELECT a.body->>'decision' FROM v2.approvals a WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id)=
      (claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id) AND a.body->>'decision' IN ('approve','reject')
      ORDER BY decision_sequence DESC LIMIT 1) = 'reject'
    OR NOT EXISTS (SELECT 1 FROM v2.executions e WHERE (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=
      (claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id,claim.run_id)
      AND e.body->>'state'='running' AND e.exit_receipt IS NULL)
    OR EXISTS (SELECT 1 FROM v2.leases other WHERE (other.scope_id,other.goal_id,other.plan_id,other.task_id)=
      (claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id) AND other.state<>'released') THEN
    RETURN NULL;
  END IF;

  -- Released leases fence writer dispatch. Lock every delivery before taking
  -- the final receipt snapshot, including deliveries on earlier predecessors.
  PERFORM 1 FROM v2.delivery_attempts d
  WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id)=(claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id)
  FOR UPDATE;
  IF EXISTS (SELECT 1 FROM v2.delivery_attempts d
    LEFT JOIN LATERAL (SELECT r.status FROM v2.effect_receipts r WHERE
      (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
      (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
      ORDER BY r.sequence DESC LIMIT 1) latest ON true
    WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id)=(claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id)
      AND latest.status IS DISTINCT FROM 'absent'
      AND NOT (COALESCE(latest.status,'unknown')='unknown' AND EXISTS (
        SELECT 1 FROM v2.g5_publish_pull_successors p JOIN v2.scheduler_claims c
          USING (scope_id,goal_id,plan_id,task_id,request_id,request_digest,run_id,attempt_id)
        WHERE (p.scope_id,p.goal_id,p.plan_id,p.task_id,p.run_id,p.action_id,p.attempt_id)=
          (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
          AND (c.request_id=claim.request_id OR c.disposition='stopped_for_successor')))) THEN RETURN NULL; END IF;

  SELECT COALESCE(MAX(l.epoch),0)+1 INTO next_epoch FROM v2.leases l
    WHERE l.scope_id=claim.scope_id AND (l.worktree_id=claim.worktree_id
      OR (l.goal_id,l.plan_id,l.task_id)=(claim.goal_id,claim.plan_id,claim.task_id));
  UPDATE v2.scheduler_claims c SET disposition='stopped_for_successor'
    WHERE (c.scope_id,c.request_id)=(claim.scope_id,claim.request_id);
  INSERT INTO v2.scheduler_claims (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id)
    VALUES (target_scope,target_goal,target_plan,target_task,target_plan_digest,target_scope_epoch,target_approval,successor);
  RETURN next_epoch;
END
$$;
REVOKE ALL ON FUNCTION v2.reassign_stopped_claim(text,v2.id,v2.id,v2.id,v2.digest,v2.counter,v2.id,v2.id,v2.id) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.reassign_stopped_claim(text,v2.id,v2.id,v2.id,v2.digest,v2.counter,v2.id,v2.id,v2.id) TO v2_app;

CREATE OR REPLACE FUNCTION v2.bind_scheduler_claim(target_scope text, target_goal v2.id, target_plan v2.id, target_task v2.id,
  target_request v2.id, target_digest v2.digest, target_run v2.id, target_attempt v2.id,
  target_lease v2.id, target_epoch v2.counter, target_worktree v2.id)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF (v2.owned(target_scope,'dispatch') AND v2.setting('role')='service' AND v2.setting('channel')='worker'
      AND v2.setting('purpose')='execution' AND target_digest IS NOT NULL) IS NOT TRUE
      OR v2.lock_open_gate(v2.setting('watermark'),v2.setting('head')) IS NOT TRUE THEN
    RAISE EXCEPTION 'scheduler_claim_binding_denied' USING ERRCODE='42501';
  END IF;

  PERFORM 1 FROM v2.goal_heads
    WHERE (scope_id,goal_id,plan_id)=(target_scope,target_goal,target_plan) AND admission_open FOR SHARE;
  IF NOT FOUND THEN RETURN false; END IF;

  UPDATE v2.scheduler_claims c SET disposition='leased', run_id=l.run_id, attempt_id=l.launch_intent,
    session_id=v2.setting('session'), lease_id=l.lease_id, lease_epoch=l.epoch, worktree_id=l.worktree_id,
    request_digest=target_digest
  FROM v2.leases l JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
  WHERE (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.request_id) =
    (target_scope,target_goal,target_plan,target_task,target_request)
    AND c.disposition='active' AND c.expires_at > clock_timestamp()
    AND (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.launch_intent,l.lease_id,l.epoch,l.worktree_id) =
      (target_scope,target_goal,target_plan,target_task,target_run,target_attempt,target_lease,target_epoch,target_worktree)
    AND l.state='held' AND NOT l.launch_started AND l.scope_epoch=c.scope_epoch
    AND l.xmin=pg_current_xact_id()::xid AND e.xmin=pg_current_xact_id()::xid
    AND e.body->>'planDigest'=c.plan_digest AND e.body->>'scopeEpoch'=c.scope_epoch::text
    AND e.body->>'sessionId'=v2.setting('session') AND e.body->>'leaseEpoch'=l.epoch::text
    AND e.body#>>'{isolation,leaseId}'=l.lease_id AND e.body#>>'{isolation,worktreeId}'=l.worktree_id
    AND NOT EXISTS (SELECT 1 FROM v2.leases other
      WHERE (other.scope_id,other.goal_id,other.plan_id,other.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id)
        AND other.lease_id<>l.lease_id
        AND NOT (other.state='released' AND other.epoch<l.epoch AND EXISTS (
          SELECT 1 FROM v2.scheduler_claims p WHERE
            (p.scope_id,p.goal_id,p.plan_id,p.task_id,p.lease_id,p.lease_epoch)=
            (other.scope_id,other.goal_id,other.plan_id,other.task_id,other.lease_id,other.epoch)
            AND p.disposition='stopped_for_successor')))
    AND l.epoch=COALESCE((SELECT s.successor_lease_epoch FROM v2.scheduler_claim_successions s
      WHERE (s.scope_id,s.goal_id,s.plan_id,s.task_id,s.successor_request_id)=
        (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.request_id)),l.epoch);
  RETURN FOUND;
END
$$;

-- Readback of a committed push authorizes no mutation. A later writer still
-- needs current approval and its original lease to dispatch the pending pull.
CREATE TABLE v2.g5_publish_push_readbacks (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  head_sha text NOT NULL CHECK (head_sha ~ '^[a-f0-9]{40}$'),
  readback_digest v2.digest NOT NULL,
  PRIMARY KEY (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id),
  FOREIGN KEY (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id) REFERENCES v2.g5_publish_dispatches
);
ALTER TABLE v2.g5_publish_push_readbacks ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_publish_push_readbacks FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON v2.g5_publish_push_readbacks TO v2_app;
CREATE POLICY push_readback_read ON v2.g5_publish_push_readbacks FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'dispatch') AND v2.setting('role')='service'
    AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution');
CREATE POLICY push_readback_write ON v2.g5_publish_push_readbacks FOR INSERT TO v2_app
  WITH CHECK (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
    AND v2.owned(scope_id,'dispatch') AND v2.setting('role')='service'
    AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution');

CREATE TABLE v2.g5_abandon_decisions (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  command_id v2.id NOT NULL,
  reason_digest v2.digest NOT NULL,
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 512),
  PRIMARY KEY (scope_id,goal_id,command_id),
  FOREIGN KEY (scope_id,goal_id,command_id) REFERENCES v2.inbox (scope_id,goal_id,command_id) DEFERRABLE INITIALLY DEFERRED
);
ALTER TABLE v2.g5_abandon_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_abandon_decisions FORCE ROW LEVEL SECURITY;
GRANT INSERT ON v2.g5_abandon_decisions TO v2_app;
CREATE POLICY g5_abandon_owner ON v2.g5_abandon_decisions FOR INSERT TO v2_app WITH CHECK (
  v2.owned(scope_id,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli'
  AND v2.setting('purpose')='execution' AND EXISTS (SELECT 1 FROM v2.goals g
    WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)=
      (g5_abandon_decisions.scope_id,g5_abandon_decisions.goal_id,v2.setting('actor'),v2.setting('principal')))
);

-- Owner commands apply this before enqueueing a terminal transition. The Goal
-- lock excludes new claims, launch and dispatch during the disposition check.
CREATE FUNCTION v2.dispose_g5_terminal_claims(target_scope text, target_goal v2.id, terminal text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
      AND v2.owned(target_scope,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli' AND v2.setting('purpose')='execution'
      AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))) IS NOT TRUE THEN RETURN false; END IF;
  -- The quarantine policies are written for this definer. Another owner could read no rows.
  IF current_user <> 'v2_owner' THEN RETURN false; END IF;

  PERFORM 1 FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id,g.owner_actor,g.owner_id)=
      (target_scope,target_goal,v2.setting('actor'),v2.setting('principal'))
      AND h.sequence=h.workflow_sequence AND NOT h.workflow_terminal_pending
      AND (terminal='finish_cancel' AND h.workflow_phase='cancelling'
        OR terminal='abandon' AND h.workflow_phase IN ('intake','reasoning','waiting_input','planning','critiquing',
          'awaiting_approval','executing','verifying','replanning','paused'))
    FOR UPDATE OF h;
  IF NOT FOUND THEN RETURN false; END IF;

  IF EXISTS (SELECT 1 FROM v2.leases l WHERE (l.scope_id,l.goal_id)=(target_scope,target_goal) AND l.state<>'released')
    OR EXISTS (SELECT 1 FROM v2.scheduler_claims c
      WHERE (c.scope_id,c.goal_id)=(target_scope,target_goal)
        AND c.disposition='leased' AND c.verified_stop_digest IS NULL)
    -- A quarantine may exist before any delivery. It blocks every terminal disposition until the Owner resolves it.
    OR EXISTS (SELECT 1 FROM v2.g5_publish_quarantines q WHERE (q.scope_id,q.goal_id)=(target_scope,target_goal)
      AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
        WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest)=
          (q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest)))
    OR EXISTS (SELECT 1 FROM v2.delivery_attempts d
      LEFT JOIN LATERAL (SELECT r.status,r.evidence_digest FROM v2.effect_receipts r WHERE
        (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
          (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
        ORDER BY sequence DESC LIMIT 1) latest ON true
      WHERE (d.scope_id,d.goal_id)=(target_scope,target_goal)
        AND COALESCE(latest.status,'unknown') NOT IN ('confirmed','absent')
        -- Only the rejection of this delivery's own quarantined receipt settles it as not ours. A delivery
        -- without a receipt stays outstanding, and so does one whose action has an unconfirmed adoption.
        -- Only a confirmation written after the quarantined receipt confirms an adoption.
        AND NOT (latest.status IS NOT DISTINCT FROM 'quarantined'
          AND EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
            WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest,r.disposition)=
              (d.scope_id,d.goal_id,d.task_id,d.action_id,latest.evidence_digest,'reject'))
          AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions a
            WHERE (a.scope_id,a.goal_id,a.task_id,a.action_id,a.disposition)=
              (d.scope_id,d.goal_id,d.task_id,d.action_id,'adopt')
              AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions s
                WHERE (s.scope_id,s.goal_id,s.task_id,s.action_id,s.evidence_digest,s.disposition)=
                  (a.scope_id,a.goal_id,a.task_id,a.action_id,a.evidence_digest,'reject'))
              AND NOT EXISTS (SELECT 1 FROM v2.effect_receipts c JOIN v2.effect_receipts w
                USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
                WHERE (c.scope_id,c.goal_id,c.task_id,c.action_id,c.status,c.evidence_digest)=
                  (a.scope_id,a.goal_id,a.task_id,a.action_id,'confirmed',a.receipt_digest)
                  AND (w.status,w.evidence_digest)=('quarantined',a.evidence_digest) AND c.sequence>w.sequence)))
        AND NOT (COALESCE(latest.status,'unknown')='unknown' AND EXISTS (
          SELECT 1 FROM v2.g5_publish_pull_successors p JOIN v2.scheduler_claims c
            USING (scope_id,goal_id,plan_id,task_id,request_id,request_digest,run_id,attempt_id)
          WHERE (p.scope_id,p.goal_id,p.plan_id,p.task_id,p.run_id,p.action_id,p.attempt_id)=
            (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
            AND c.disposition='stopped_for_successor'))) THEN
    RETURN false;
  END IF;

  UPDATE v2.scheduler_claims c SET disposition = CASE WHEN c.disposition='active' THEN 'abandoned' ELSE 'cancelled' END
    WHERE (c.scope_id,c.goal_id)=(target_scope,target_goal) AND c.disposition IN ('active','leased');
  RETURN true;
END
$$;
REVOKE ALL ON FUNCTION v2.dispose_g5_terminal_claims(text,v2.id,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.dispose_g5_terminal_claims(text,v2.id,text) TO v2_app;

-- An independent reader may observe a completed pull even if a live approval
-- check denies 0060. Keeping the observation never authorizes another write.
CREATE TABLE v2.g5_publish_pull_readbacks (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  receipt_digest v2.digest NOT NULL,
  readback_digest v2.digest NOT NULL,
  PRIMARY KEY (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id),
  FOREIGN KEY (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id) REFERENCES v2.g5_publish_dispatches
);
ALTER TABLE v2.g5_publish_pull_readbacks ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_publish_pull_readbacks FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON v2.g5_publish_pull_readbacks TO v2_app;
CREATE POLICY pull_readback_read ON v2.g5_publish_pull_readbacks FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'dispatch') AND v2.setting('role')='service'
    AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution');
CREATE POLICY pull_readback_write ON v2.g5_publish_pull_readbacks FOR INSERT TO v2_app
  WITH CHECK (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
    AND v2.owned(scope_id,'dispatch') AND v2.setting('role')='service'
    AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution');
