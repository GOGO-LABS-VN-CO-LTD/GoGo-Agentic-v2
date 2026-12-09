CREATE TABLE v2.g5_readback_attestations (
  proof_version integer NOT NULL CHECK (proof_version=1),
  environment_id v2.id NOT NULL,
  scope_id text NOT NULL,
  request_id v2.id NOT NULL,
  request_digest v2.digest NOT NULL,
  attempt_id v2.id NOT NULL,
  action_id v2.digest NOT NULL,
  receipt_digest v2.digest NOT NULL,
  readback_digest v2.digest NOT NULL,
  PRIMARY KEY (environment_id,scope_id,request_id)
);
REVOKE ALL ON v2.g5_readback_attestations FROM PUBLIC;
GRANT SELECT ON v2.g5_readback_attestations TO v2_app;
ALTER TABLE v2.g5_readback_attestations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_readback_attestations FORCE ROW LEVEL SECURITY;
CREATE POLICY readback_dispatch ON v2.g5_readback_attestations FOR SELECT TO v2_app,v2_owner
  USING (environment_id=v2.setting('environment') AND v2.owned(scope_id,'dispatch')
    AND v2.setting('role')='service' AND v2.setting('channel')='worker');
CREATE POLICY readback_issue ON v2.g5_readback_attestations FOR INSERT TO v2_owner
  WITH CHECK (session_user='g5_control' AND environment_id=v2.setting('environment')
    AND v2.owned(scope_id,'dispatch') AND v2.setting('role')='service' AND v2.setting('channel')='worker');

-- Replace the 0059 body in place so the six-argument call has no bypass.
CREATE OR REPLACE FUNCTION v2.complete_claim(binding jsonb, expected_request v2.digest, target_action v2.digest,
  receipt_digest v2.digest, readback_digest v2.digest, approval_policy v2.id)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  target_scope text := v2.json_scope(binding#>'{path,scope}');
  target_goal v2.id := binding#>>'{path,goalId}';
  target_plan v2.id := binding#>>'{path,planId}';
  target_task v2.id := binding#>>'{path,taskId}';
  target_request v2.id := binding->>'claimRequestId';
  target_attempt v2.id := binding->>'attemptId';
  c v2.scheduler_claims%ROWTYPE;
  proof jsonb;
  receipt_ref jsonb;
BEGIN
  IF (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET') AND v2.owned(target_scope,'dispatch')
      AND v2.setting('role')='service' AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution'
      AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))) IS NOT TRUE THEN
    RAISE EXCEPTION 'completion_authority_denied' USING ERRCODE='42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.resolve_principal('worker',v2.setting('external_digest'),target_scope) w
      WHERE (w.actor_id,w.principal_id,w.role,w.epoch::text)=
        (v2.setting('actor'),v2.setting('principal'),'service',v2.setting('epoch'))) THEN
    RAISE EXCEPTION 'completion_worker_denied' USING ERRCODE='42501';
  END IF;
  IF binding->>'version' IS DISTINCT FROM '2' OR receipt_digest IS NULL OR readback_digest IS NULL THEN
    RETURN false;
  END IF;

  -- Match the lock order used by lease and command writers, even on replay.
  PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id)=(target_scope,target_goal) FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT sc.* INTO c FROM v2.scheduler_claims sc
    WHERE (sc.scope_id,sc.goal_id,sc.plan_id,sc.task_id,sc.request_id,sc.request_digest,sc.attempt_id,sc.session_id)=
      (target_scope,target_goal,target_plan,target_task,target_request,expected_request,target_attempt,v2.setting('session'))
      AND (sc.run_id,sc.lease_id,sc.lease_epoch::text,sc.worktree_id,sc.session_id,sc.plan_digest,sc.scope_epoch::text,sc.approval_id)=
        (binding#>>'{path,executionRunId}',binding->>'leaseId',binding->>'leaseEpoch',binding->>'worktreeId',
         binding->>'sessionId',binding->>'planDigest',binding->>'scopeEpoch',binding->>'approvalId')
      AND sc.disposition IN ('leased','succeeded') AND sc.verified_stop_digest IS NOT NULL
    FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  proof := jsonb_build_object('environment',v2.setting('environment'),'request',expected_request,'attempt',target_attempt,
    'action',target_action,'receipt',receipt_digest,'readback',readback_digest);
  IF c.disposition='leased' THEN
    IF approval_policy IS NULL THEN RETURN false; END IF;

    PERFORM 1 FROM v2.goal_heads h
      WHERE (h.scope_id,h.goal_id,h.plan_id,h.scope_epoch)=(c.scope_id,c.goal_id,c.plan_id,c.scope_epoch)
        AND h.intake_digest IS NULL AND h.admission_open AND h.workflow_phase='executing' AND h.sequence=h.workflow_sequence
        AND NOT h.workflow_fenced AND NOT h.workflow_needs_reconciliation AND NOT h.workflow_terminal_pending
        AND h.recovery_readback IS NULL AND COALESCE(h.workflow_resume_sequence,0)<=h.workflow_sequence
        AND NOT EXISTS (SELECT 1 FROM v2.task_fences f WHERE
          (f.scope_id,f.goal_id,f.plan_id,f.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id))
        AND NOT EXISTS (SELECT 1 FROM v2.g5_attempt_cancellations x WHERE
          (x.scope_id,x.goal_id,x.plan_id,x.task_id,x.run_id,x.attempt_id)=
          (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.attempt_id) AND x.disposition='cancelled');
    IF NOT FOUND THEN RETURN false; END IF;

    PERFORM 1 FROM v2.goals g JOIN v2.plan_versions p USING (scope_id,goal_id)
      JOIN LATERAL (SELECT a.* FROM v2.approvals a WHERE (a.scope_id,a.goal_id,a.plan_id)=(p.scope_id,p.goal_id,p.plan_id)
        AND a.task_id IS NULL AND a.body->>'decision' IN ('approve','reject')
        ORDER BY a.decision_sequence DESC LIMIT 1) approval ON true
      WHERE (p.scope_id,p.goal_id,p.plan_id,p.digest)=(c.scope_id,c.goal_id,c.plan_id,c.plan_digest)
        AND (approval.approval_id,approval.plan_digest,approval.body->>'decision')=(c.approval_id,c.plan_digest,'approve')
        AND (approval.body#>>'{owner,actorId}',approval.body#>>'{owner,principalId}')=(g.owner_actor,g.owner_id)
        AND approval.body->>'scopeEpoch'=c.scope_epoch::text AND p.body->>'scopeEpoch'=c.scope_epoch::text
        AND approval.body->>'planRevision'=p.revision::text
        AND approval.body->>'effectiveConfigDigest'=p.body->>'effectiveConfigDigest'
        AND approval.body->>'grantSnapshotDigest'=p.body->>'grantSnapshotDigest'
        AND (approval.body->>'decidedAt')::timestamptz<=statement_timestamp()
        AND approval.body#>>'{authorization,grantId}' IS NOT NULL
        AND v2.control_grant(c.scope_id,approval.body#>>'{authorization,grantId}',
          (approval.body#>>'{authorization,revision}')::bigint,(approval.body#>>'{authorization,revokeEpoch}')::bigint,
          g.owner_actor,g.owner_id,'approval',c.plan_id,'approve','owner-review',p.body->>'approvalCapabilityId',
          approval_policy,c.goal_id,c.plan_id,NULL)
        AND (SELECT a.body->>'decision' FROM v2.approvals a
          WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id)
            AND a.body->>'decision' IN ('approve','reject') ORDER BY a.decision_sequence DESC LIMIT 1) IS DISTINCT FROM 'reject';
    IF NOT FOUND THEN RETURN false; END IF;
  END IF;

  -- Freeze the released lease and its delivery set before verifying the receipt.
  PERFORM 1 FROM v2.leases l WHERE
    (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch,l.worktree_id,l.scope_epoch,l.launch_intent)=
    (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.lease_id,c.lease_epoch,c.worktree_id,c.scope_epoch,c.attempt_id)
    AND (l.body#>>'{holder,actorId}',l.body#>>'{holder,principalId}')=(v2.setting('actor'),v2.setting('principal'))
    AND l.state='released' AND l.launch_started FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  -- Receipt inserts take a foreign-key lock on the delivery. Acquire the
  -- conflicting lock before reading the latest sequence in a fresh snapshot.
  PERFORM 1 FROM v2.delivery_attempts d WHERE
    (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)=
    (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,target_action,c.attempt_id) FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT jsonb_build_object('evidenceId',latest.evidence_id,'revision',latest.evidence_revision,'digest',latest.evidence_digest)
    INTO receipt_ref FROM v2.delivery_attempts d
    JOIN v2.g5_publish_dispatches m USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
    JOIN LATERAL (SELECT r.status,r.evidence_id,r.evidence_revision,r.evidence_digest FROM v2.effect_receipts r WHERE
      (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
      (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
      ORDER BY r.sequence DESC LIMIT 1) latest ON true
    WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.lease_id,d.lease_epoch,d.attempt_id,d.action_id)=
      (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.lease_id,c.lease_epoch,c.attempt_id,target_action)
      AND d.g5_publish_fenced AND d.body->>'kind'='g5_publish'
      AND NOT EXISTS (SELECT 1 FROM v2.delivery_attempts other
        WHERE (other.scope_id,other.goal_id,other.plan_id,other.task_id,other.run_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id)
          AND (other.action_id,other.attempt_id)<>(d.action_id,d.attempt_id))
      AND latest.status='confirmed' AND latest.evidence_digest=receipt_digest;
  IF NOT FOUND THEN RETURN false; END IF;

  IF NOT EXISTS (SELECT 1 FROM v2.g5_readback_attestations a
      WHERE (a.proof_version,a.environment_id,a.scope_id,a.request_id,a.request_digest,
             a.attempt_id,a.action_id,a.receipt_digest,a.readback_digest)=
            (1,v2.setting('environment'),c.scope_id,c.request_id,c.request_digest,
             c.attempt_id,target_action,complete_claim.receipt_digest,complete_claim.readback_digest)) THEN
    RETURN false;
  END IF;
  IF c.disposition='succeeded' THEN
    RETURN c.completion=proof AND EXISTS (SELECT 1 FROM v2.executions e
      WHERE (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id)
        AND e.body->>'state'='succeeded' AND e.body->>'invocationId'=binding->>'invocationId'
        AND e.exit_receipt=receipt_ref);
  END IF;

  UPDATE v2.executions e SET body=jsonb_set(body,'{state}','"verifying"')
    WHERE (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id)
      AND e.body->>'state'='running' AND e.body->>'planDigest'=c.plan_digest AND e.body->>'scopeEpoch'=c.scope_epoch::text
      AND e.body->>'invocationId'=binding->>'invocationId' AND e.body->>'sessionId'=c.session_id AND e.body->>'leaseEpoch'=c.lease_epoch::text
      AND e.body#>>'{isolation,leaseId}'=c.lease_id AND e.body#>>'{isolation,worktreeId}'=c.worktree_id;
  IF NOT FOUND THEN RETURN false; END IF;
  UPDATE v2.executions e SET body=jsonb_set(body,'{state}','"succeeded"'),exit_receipt=receipt_ref
    WHERE (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id)
      AND e.body->>'state'='verifying';
  IF NOT FOUND THEN RAISE EXCEPTION 'completion_execution_lost'; END IF;
  UPDATE v2.scheduler_claims SET disposition='succeeded',completion=proof
    WHERE (scope_id,request_id)=(c.scope_id,c.request_id) AND disposition='leased';
  IF NOT FOUND THEN RAISE EXCEPTION 'completion_claim_lost'; END IF;
  RETURN true;
END
$$;

CREATE FUNCTION v2.attest_g5_readback(proof_version integer, environment_id v2.id, binding jsonb,
  expected_request v2.digest, target_action v2.digest, receipt_digest v2.digest, readback_digest v2.digest, approval_policy v2.id)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  target_scope text := v2.json_scope(binding#>'{path,scope}');
  target_request v2.id := binding->>'claimRequestId';
  target_attempt v2.id := binding->>'attemptId';
BEGIN
  IF session_user<>'g5_control' OR NOT pg_has_role(session_user,'v2_runtime_admin','SET') THEN
    RAISE EXCEPTION 'readback_authority_denied' USING ERRCODE='42501';
  END IF;
  IF (proof_version=1 AND environment_id=v2.setting('environment') AND binding->>'version'='2'
      AND v2.owned(target_scope,'dispatch') AND v2.setting('role')='service'
      AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution'
      AND num_nonnulls(target_request,target_attempt,expected_request,target_action,receipt_digest,readback_digest)=6
      AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))) IS NOT TRUE THEN
    RETURN false;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.resolve_principal('worker',v2.setting('external_digest'),target_scope) w
      WHERE (w.actor_id,w.principal_id,w.role,w.epoch::text)=
        (v2.setting('actor'),v2.setting('principal'),'service',v2.setting('epoch'))) THEN
    RAISE EXCEPTION 'readback_worker_denied' USING ERRCODE='42501';
  END IF;

  -- Roll back the insertion on any denied completion. The table has no foreign
  -- key locks, so complete_claim retains its goal, claim, lease, delivery order.
  BEGIN
    INSERT INTO v2.g5_readback_attestations
      VALUES (proof_version,environment_id,target_scope,target_request,expected_request,
        target_attempt,target_action,receipt_digest,readback_digest)
      ON CONFLICT ON CONSTRAINT g5_readback_attestations_pkey DO NOTHING;
    IF v2.complete_claim(binding,expected_request,target_action,receipt_digest,readback_digest,approval_policy)
        IS NOT TRUE THEN
      RAISE SQLSTATE 'G5060';
    END IF;
  EXCEPTION WHEN SQLSTATE 'G5060' THEN
    RETURN false;
  END;
  RETURN true;
END
$$;
REVOKE ALL ON FUNCTION v2.attest_g5_readback(integer,v2.id,jsonb,v2.digest,v2.digest,v2.digest,v2.digest,v2.id) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.attest_g5_readback(integer,v2.id,jsonb,v2.digest,v2.digest,v2.digest,v2.digest,v2.id) TO v2_app;

