ALTER TABLE v2.scheduler_claims
  DROP CONSTRAINT scheduler_claims_disposition_check,
  ADD COLUMN run_id v2.id,
  ADD COLUMN attempt_id v2.id,
  ADD COLUMN session_id v2.id,
  ADD COLUMN lease_id v2.id,
  ADD COLUMN lease_epoch v2.counter,
  ADD COLUMN worktree_id v2.id,
  ADD COLUMN request_digest v2.digest,
  ADD COLUMN verified_stop_digest v2.digest,
  ADD CONSTRAINT scheduler_claim_disposition CHECK (
    disposition IN ('active','abandoned','leased','cancelled','released','superseded')
    AND num_nonnulls(run_id,attempt_id,session_id,lease_id,lease_epoch,worktree_id,request_digest) =
      CASE WHEN run_id IS NULL THEN 0 ELSE 7 END
    AND (run_id IS NOT NULL OR disposition NOT IN ('leased','cancelled','released'))
    AND (run_id IS NULL OR disposition NOT IN ('active','abandoned'))
    AND (verified_stop_digest IS NULL OR run_id IS NOT NULL)
  ),
  ADD CONSTRAINT scheduler_claim_lease_fkey FOREIGN KEY (scope_id,goal_id,plan_id,task_id,run_id,lease_id,lease_epoch)
    REFERENCES v2.leases (scope_id,goal_id,plan_id,task_id,run_id,lease_id,epoch);

REVOKE ALL ON v2.scheduler_claims FROM PUBLIC;

CREATE SCHEMA v2_stop_crypto;
CREATE EXTENSION pgcrypto WITH SCHEMA v2_stop_crypto;
REVOKE ALL ON SCHEMA v2_stop_crypto FROM PUBLIC;

CREATE TABLE v2.g5_stop_authority (
  environment_id v2.id PRIMARY KEY,
  secret bytea NOT NULL CHECK (octet_length(secret) = 32)
);
REVOKE ALL ON v2.g5_stop_authority FROM PUBLIC;
GRANT INSERT ON v2.g5_stop_authority TO v2_provision;
ALTER TABLE v2.g5_stop_authority ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_stop_authority FORCE ROW LEVEL SECURITY;
CREATE POLICY g5_stop_authority_owner_read ON v2.g5_stop_authority
  FOR SELECT TO v2_owner USING (environment_id = v2.setting('environment'));
CREATE POLICY g5_stop_authority_provision_insert ON v2.g5_stop_authority
  FOR INSERT TO v2_provision WITH CHECK (
    environment_id = (SELECT d.environment_id FROM v2.deployment d WHERE d.singleton)
  );

-- Unbound 0056 claims stay active and fenced if there is any lease history.
-- Only pre-lease abandonment allows another request for the same logical task.
DROP INDEX v2.scheduler_claims_active_task;
CREATE UNIQUE INDEX scheduler_claims_active_task ON v2.scheduler_claims (scope_id,goal_id,plan_id,task_id)
  WHERE disposition <> 'abandoned';

CREATE POLICY claim_execution_read ON v2.executions FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'dispatch') OR v2.owned(scope_id,'command'));
CREATE POLICY claim_control_read ON v2.scheduler_claims TO v2_owner
  USING (v2.owned(scope_id,'command'));
CREATE POLICY claim_owner_goal ON v2.goals FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'command') AND owner_actor=v2.setting('actor') AND owner_id=v2.setting('principal'));
CREATE POLICY claim_control_leases ON v2.leases FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'command'));
CREATE POLICY claim_control_head ON v2.goal_heads FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'command'));
CREATE POLICY claim_control_head_lock ON v2.goal_heads FOR UPDATE TO v2_owner
  USING (v2.owned(scope_id,'command')) WITH CHECK (false);
CREATE POLICY claim_replan_read ON v2.replan_decisions FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'command'));
CREATE POLICY claim_cancellation_read ON v2.g5_attempt_cancellations FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'));
CREATE POLICY claim_effect_attempt_read ON v2.delivery_attempts FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'dispatch') OR v2.owned(scope_id,'command'));
CREATE POLICY claim_effect_receipt_read ON v2.effect_receipts FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'dispatch') OR v2.owned(scope_id,'command'));

CREATE FUNCTION v2.bind_scheduler_claim(target_scope text, target_goal v2.id, target_plan v2.id, target_task v2.id,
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
        AND other.lease_id<>l.lease_id);
  RETURN FOUND;
END
$$;

CREATE FUNCTION v2.reconcile_scheduler_claim(target_scope text, target_goal v2.id, target_plan v2.id, target_task v2.id,
  target_request v2.id, target_digest v2.digest, target_run v2.id, target_attempt v2.id,
  target_lease v2.id, target_epoch v2.counter, target_worktree v2.id, verified_stop v2.digest DEFAULT NULL,
  stop_attestation v2.digest DEFAULT NULL)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE worker boolean := v2.owned(target_scope,'dispatch') AND v2.setting('role')='service'
                          AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution';
DECLARE owner_cli boolean := v2.owned(target_scope,'command') AND v2.setting('role')='owner'
                            AND v2.setting('channel')='cli' AND v2.setting('purpose')='execution';
BEGIN
  IF (worker OR (owner_cli AND verified_stop IS NULL)) IS NOT TRUE
      OR v2.lock_open_gate(v2.setting('watermark'),v2.setting('head')) IS NOT TRUE THEN
    RAISE EXCEPTION 'scheduler_claim_reconciliation_denied' USING ERRCODE='42501';
  END IF;

  IF owner_cli AND NOT EXISTS (SELECT 1 FROM v2.goals
    WHERE (scope_id,goal_id)=(target_scope,target_goal)
      AND owner_actor=v2.setting('actor') AND owner_id=v2.setting('principal')) THEN
    RAISE EXCEPTION 'scheduler_claim_reconciliation_denied' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=(target_scope,target_goal) FOR SHARE;
  IF NOT FOUND THEN RETURN false; END IF;

  -- The host signs only after verifying the stop and saved-work evidence. The
  -- request digest binds the attempt, session, lease and worktree.
  IF verified_stop IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM v2.g5_stop_authority a
    WHERE a.environment_id=v2.setting('environment')
      AND decode(stop_attestation,'hex')=v2_stop_crypto.hmac(
        convert_to('g5-scheduler-stop-v1:' || a.environment_id || ':' || target_digest || ':' || verified_stop,'UTF8'),
        a.secret,'sha256')
  ) THEN
    RETURN false;
  END IF;

  -- Attach authenticated evidence in the lease release transaction.
  UPDATE v2.scheduler_claims c
    SET verified_stop_digest=COALESCE(c.verified_stop_digest,verified_stop),
        disposition=CASE
          WHEN EXISTS (SELECT 1 FROM v2.delivery_attempts a
            WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.lease_id,a.lease_epoch) =
                  (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.lease_id,c.lease_epoch)
              AND COALESCE((SELECT r.status FROM v2.effect_receipts r
                WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id) =
                      (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)
                ORDER BY r.sequence DESC LIMIT 1),'unknown') NOT IN ('confirmed','absent')) THEN 'leased'
          WHEN (c.verified_stop_digest IS NOT NULL OR verified_stop IS NOT NULL)
            AND EXISTS (SELECT 1 FROM v2.g5_attempt_cancellations x
              WHERE (x.scope_id,x.goal_id,x.plan_id,x.task_id,x.claim_request_id,x.request_digest,
                     x.run_id,x.attempt_id,x.session_id,x.lease_id,x.lease_epoch) =
                    (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.request_id,c.request_digest,
                     c.run_id,c.attempt_id,c.session_id,c.lease_id,c.lease_epoch)
                AND x.disposition='cancelled') THEN 'cancelled'
          WHEN worker AND e.body->>'state'='succeeded' THEN 'released'
          ELSE 'leased'
        END
  FROM v2.leases l JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
  WHERE (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.request_id,c.request_digest,
         c.run_id,c.attempt_id,c.lease_id,c.lease_epoch,c.worktree_id) =
        (target_scope,target_goal,target_plan,target_task,target_request,target_digest,
         target_run,target_attempt,target_lease,target_epoch,target_worktree)
    AND c.disposition='leased' AND (owner_cli OR c.session_id=v2.setting('session'))
    AND (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.launch_intent,l.lease_id,l.epoch,l.worktree_id) =
        (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.attempt_id,c.lease_id,c.lease_epoch,c.worktree_id)
    AND l.state='released' AND l.scope_epoch=c.scope_epoch
    AND (verified_stop IS NULL OR (l.launch_started AND l.xmin=pg_current_xact_id()::xid))
    AND e.body->>'sessionId'=c.session_id AND e.body->>'leaseEpoch'=c.lease_epoch::text
    AND e.body#>>'{isolation,leaseId}'=c.lease_id AND e.body#>>'{isolation,worktreeId}'=c.worktree_id
    AND e.body->>'planDigest'=c.plan_digest AND e.body->>'scopeEpoch'=c.scope_epoch::text;
  RETURN FOUND;
END
$$;

CREATE FUNCTION v2.supersede_scheduler_claims(target_scope text, target_goal v2.id, previous_plan v2.id,
  replacement_plan v2.id, replacement_epoch v2.counter, decision v2.id)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF (v2.owned(target_scope,'command') AND v2.setting('role')='service'
      AND v2.setting('channel')='worker' AND v2.setting('purpose')='planning') IS NOT TRUE
      OR v2.lock_open_gate(v2.setting('watermark'),v2.setting('head')) IS NOT TRUE THEN
    RAISE EXCEPTION 'scheduler_claim_replan_denied' USING ERRCODE='42501';
  END IF;
  -- Commands has already locked and advanced this head and recorded the material decision.
  IF NOT EXISTS (SELECT 1 FROM v2.goal_heads h JOIN v2.replan_decisions d USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id,h.plan_id,h.scope_epoch)=(target_scope,target_goal,replacement_plan,replacement_epoch)
      AND NOT h.admission_open AND (d.plan_id,d.decision_id)=(previous_plan,decision)
      AND d.body->>'impact'='material' AND d.body->>'replacementPlanId'=replacement_plan
      AND (d.body->>'scopeEpoch')::bigint=replacement_epoch-1)
    OR EXISTS (SELECT 1 FROM v2.leases WHERE (scope_id,goal_id)=(target_scope,target_goal) AND state<>'released') THEN
    RAISE EXCEPTION 'scheduler_claim_replan_binding' USING ERRCODE='42501';
  END IF;
  UPDATE v2.scheduler_claims SET disposition='superseded'
    WHERE (scope_id,goal_id,plan_id)=(target_scope,target_goal,previous_plan)
      AND disposition IN ('active','leased');
END
$$;

REVOKE ALL ON FUNCTION
  v2.bind_scheduler_claim(text,v2.id,v2.id,v2.id,v2.id,v2.digest,v2.id,v2.id,v2.id,v2.counter,v2.id),
  v2.reconcile_scheduler_claim(text,v2.id,v2.id,v2.id,v2.id,v2.digest,v2.id,v2.id,v2.id,v2.counter,v2.id,v2.digest,v2.digest),
  v2.supersede_scheduler_claims(text,v2.id,v2.id,v2.id,v2.counter,v2.id) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  v2.bind_scheduler_claim(text,v2.id,v2.id,v2.id,v2.id,v2.digest,v2.id,v2.id,v2.id,v2.counter,v2.id),
  v2.reconcile_scheduler_claim(text,v2.id,v2.id,v2.id,v2.id,v2.digest,v2.id,v2.id,v2.id,v2.counter,v2.id,v2.digest,v2.digest),
  v2.supersede_scheduler_claims(text,v2.id,v2.id,v2.id,v2.counter,v2.id) TO v2_app;
