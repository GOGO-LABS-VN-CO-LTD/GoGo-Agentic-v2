CREATE TABLE v2.stopped_claim_releases (
  scope_id text NOT NULL,
  request_id v2.id NOT NULL,
  proof_digest v2.digest NOT NULL,
  receipt jsonb NOT NULL,
  released_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, request_id)
);
ALTER TABLE v2.stopped_claim_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.stopped_claim_releases FORCE ROW LEVEL SECURITY;
CREATE POLICY stopped_claim_release_read ON v2.stopped_claim_releases FOR SELECT TO v2_policy
  USING (v2.g5_preplan_close_actor(scope_id));
CREATE POLICY stopped_claim_release_append ON v2.stopped_claim_releases FOR INSERT TO v2_policy
  WITH CHECK (v2.g5_preplan_close_actor(scope_id));
GRANT SELECT (scope_id,request_id,proof_digest,receipt), INSERT (scope_id,request_id,proof_digest,receipt)
  ON v2.stopped_claim_releases TO v2_policy;

GRANT SELECT (scope_id,goal_id,plan_id,task_id,request_id,run_id,attempt_id,request_digest,lease_id,lease_epoch,
  worktree_id,session_id,scope_epoch,verified_stop_digest,plan_digest,approval_id,disposition),
  UPDATE (disposition) ON v2.scheduler_claims TO v2_policy;
CREATE POLICY owner_recovery_claim_read ON v2.scheduler_claims FOR SELECT TO v2_policy
  USING (v2.g5_preplan_close_actor(scope_id));
CREATE POLICY owner_recovery_claim_lock ON v2.scheduler_claims FOR UPDATE TO v2_policy
  USING (v2.g5_preplan_close_actor(scope_id))
  WITH CHECK (v2.g5_preplan_close_actor(scope_id) AND disposition='cancelled');

GRANT SELECT (scope_id,goal_id,plan_id,task_id,run_id,lease_id,epoch,worktree_id,launch_intent,
  launch_started,scope_epoch,body,state), UPDATE (state) ON v2.leases TO v2_policy;
CREATE POLICY owner_recovery_lease_read ON v2.leases FOR SELECT TO v2_policy
  USING (v2.g5_preplan_close_actor(scope_id));
CREATE POLICY owner_recovery_lease_lock ON v2.leases FOR UPDATE TO v2_policy
  USING (v2.g5_preplan_close_actor(scope_id)) WITH CHECK (false);

GRANT SELECT (scope_id,goal_id,plan_id,task_id,run_id,action_id) ON v2.action_intents TO v2_policy;
GRANT SELECT (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id) ON v2.delivery_attempts TO v2_policy;
GRANT SELECT (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_digest)
  ON v2.effect_receipts TO v2_policy;
GRANT SELECT (scope_id,goal_id,logical_run_id,task_id,effect_kind,target_digest) ON v2.g5_logical_publish_effects TO v2_policy;
GRANT SELECT (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,request_id,request_digest)
  ON v2.g5_publish_pull_successors TO v2_policy;
GRANT SELECT (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,effect_kind)
  ON v2.g5_publish_effect_dispatches TO v2_policy;
GRANT SELECT (scope_id,goal_id,logical_run_id,task_id,effect_kind,target_digest) ON v2.g5_publish_effect_deliveries TO v2_policy;
GRANT SELECT (scope_id,goal_id,task_id,action_id,evidence_digest) ON v2.g5_publish_quarantines TO v2_policy;
GRANT SELECT (scope_id,goal_id,task_id,action_id,evidence_digest,disposition,receipt_digest,readback_digest)
  ON v2.g5_publish_quarantine_resolutions TO v2_policy;
GRANT SELECT (scope_id,goal_id,task_id,action_id,evidence_digest,receipt_digest,readback_digest)
  ON v2.g5_publish_adoption_proofs TO v2_policy;
GRANT EXECUTE ON FUNCTION v2.g5_quarantine_fenced(text,v2.id,v2.id,v2.id,v2.digest) TO v2_policy;

GRANT SELECT (scope_id,goal_id) ON v2.executions TO v2_policy;
GRANT SELECT (scope_id,goal_id,approval_id) ON v2.owner_run_requirements TO v2_policy;
GRANT SELECT (scope_id,goal_id,body) ON v2.owner_review_responses TO v2_policy;
GRANT SELECT (scope_id,goal_id,plan_id,task_id,decision_sequence,approval_id,plan_digest,body) ON v2.approvals TO v2_policy;
GRANT SELECT (scope_id,goal_id,workflow_control) ON v2.outbox TO v2_policy;
GRANT SELECT (scope_id,goal_id,phase) ON v2.workflow_steps TO v2_policy;
GRANT SELECT (environment_id,spki_digest) ON v2.g5_owner_key_pin TO v2_policy;
CREATE POLICY owner_recovery_pin_read ON v2.g5_owner_key_pin FOR SELECT TO v2_policy
  USING (environment_id=v2.setting('environment'));
GRANT SELECT (plan_id,scope_epoch,workflow_fenced,workflow_terminal_pending,workflow_block,workflow_resume_sequence,
  workflow_needs_reconciliation,intake_digest,recovery_readback,workflow_wait,workflow_key,recovery_generation,workflow_approval_requested) ON v2.goal_heads TO v2_policy;

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['action_intents','workflow_steps','delivery_attempts','effect_receipts','g5_publish_effect_deliveries',
    'g5_publish_quarantines','g5_publish_quarantine_resolutions','g5_publish_adoption_proofs',
    'g5_logical_publish_effects','g5_publish_pull_successors','g5_publish_effect_dispatches',
    'executions','owner_run_requirements','owner_review_responses','approvals','outbox'] LOOP
    EXECUTE format('CREATE POLICY owner_recovery_read ON v2.%I FOR SELECT TO v2_policy
      USING (v2.g5_preplan_close_actor(scope_id))', relation);
  END LOOP;
END $$;

-- A committed cancel authorizes only its exact finish command. If the worker
-- was unavailable past the short grant window, refresh that same grant while
-- finishing under the Goal lock. The original proof and issue time stay fixed.
ALTER TABLE v2.preplan_close_issuances DROP CONSTRAINT preplan_close_issuances_check;
ALTER TABLE v2.preplan_close_issuances ADD CONSTRAINT close_issuance_lifetime CHECK (expires_at > issued_at
  AND (claims->>'action' IS NOT DISTINCT FROM 'close-unadmitted-goal' OR expires_at <= issued_at + interval '5 minutes'));
GRANT UPDATE (expires_at) ON v2.preplan_close_issuances TO v2_policy;
CREATE POLICY unadmitted_close_refresh ON v2.preplan_close_issuances FOR UPDATE TO v2_policy
  USING (v2.g5_preplan_close_actor(scope_id) AND claims->>'action'='close-unadmitted-goal')
  WITH CHECK (v2.g5_preplan_close_actor(scope_id) AND claims->>'action'='close-unadmitted-goal');
GRANT UPDATE (expires_at,body) ON v2.grants TO v2_policy;
CREATE POLICY unadmitted_close_grant_refresh ON v2.grants FOR UPDATE TO v2_policy
  USING (v2.g5_preplan_close_actor(scope_id) AND EXISTS (
    SELECT 1 FROM v2.preplan_close_issuances r WHERE (r.scope_id,r.grant_id)=(grants.scope_id,grants.grant_id)
      AND r.claims->>'action'='close-unadmitted-goal'))
  WITH CHECK (v2.g5_preplan_close_actor(scope_id) AND EXISTS (
    SELECT 1 FROM v2.preplan_close_issuances r WHERE (r.scope_id,r.grant_id)=(grants.scope_id,grants.grant_id)
      AND r.claims->>'action'='close-unadmitted-goal'));

GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.g5_owner_recovery_actor(s text,owner_session text,key_digest text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,v2,pg_temp AS $$
  SELECT (v2.g5_preplan_close_actor(s) AND owner_session=v2.setting('session')
    AND EXISTS (SELECT 1 FROM v2.identity_bindings b
      WHERE (b.scope_id,b.actor_id,b.principal_id,b.epoch::text,b.channel,b.external_digest)
        =(s,v2.setting('actor'),v2.setting('principal'),v2.setting('epoch'),'cli',v2.setting('external_digest'))
        AND b.active)
    AND EXISTS (SELECT 1 FROM v2.g5_owner_key_pin p
      WHERE (p.environment_id,p.spki_digest)=(v2.setting('environment'),key_digest))) IS TRUE
$$;
ALTER FUNCTION v2.g5_owner_recovery_actor(text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.g5_owner_recovery_actor(text,text,text) FROM PUBLIC;

CREATE FUNCTION v2.release_stopped_claim(s text, payload jsonb, proof v2.digest, attestation v2.digest)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
DECLARE
  claims jsonb := payload->'claims';
  target jsonb := claims->'path';
  g v2.id := target->>'goalId';
  request_key v2.id := claims->>'requestId';
  saved_digest v2.digest;
  receipt_body jsonb;
BEGIN
  IF NOT v2.g5_owner_recovery_actor(s,payload->>'ownerSession',payload->>'ownerKeyDigest') OR proof IS NULL
    OR (claims->>'action',v2.json_scope(target->'scope'),claims#>>'{owner,actorId}',claims#>>'{owner,principalId}',
      claims->>'environmentId',claims->>'policyDigest',claims->>'scopeEpoch')
      IS DISTINCT FROM ('release-stopped-claim'::text,s,v2.setting('actor'),v2.setting('principal'),
        v2.setting('environment'),v2.setting('policy'),v2.setting('epoch'))
    OR NOT EXISTS (SELECT 1 FROM v2.deployment WHERE singleton
      AND (environment_id,policy_digest)=(claims->>'environmentId',claims->>'policyDigest')) THEN
    RETURN NULL;
  END IF;

  IF attestation IS NOT NULL THEN
    IF sha256(decode(attestation,'hex')) IS DISTINCT FROM sha256(decode(v2.preplan_close_attestation(payload,proof),'hex')) THEN
      RETURN NULL;
    END IF;
    -- Match the publication writer's head -> claim -> lease lock order.
    PERFORM 1 FROM v2.goal_heads h JOIN v2.goals goal USING (scope_id,goal_id)
      WHERE (h.scope_id,h.goal_id,goal.owner_actor,goal.owner_id)=(s,g,v2.setting('actor'),v2.setting('principal'))
        AND goal.body->>'environmentId'=claims->>'environmentId' FOR UPDATE OF h;
    IF NOT FOUND THEN RETURN NULL; END IF;
  END IF;

  -- A readback has no custody attestation and cannot acquire mutation locks.
  SELECT r.proof_digest,r.receipt INTO saved_digest,receipt_body
    FROM v2.stopped_claim_releases r JOIN v2.goals goal ON (goal.scope_id,goal.goal_id)=(r.scope_id,g)
    WHERE (r.scope_id,r.request_id,r.receipt->'path',r.receipt->'owner')=(s,request_key,target,claims->'owner')
      AND (goal.owner_actor,goal.owner_id,goal.body->>'environmentId')=
        (v2.setting('actor'),v2.setting('principal'),claims->>'environmentId');
  IF FOUND THEN
    RETURN CASE WHEN proof=saved_digest THEN receipt_body ELSE '"conflict"'::jsonb END;
  END IF;
  IF attestation IS NULL THEN RETURN NULL; END IF;
  IF (claims->>'expiresAt')::timestamptz <= clock_timestamp() THEN RETURN NULL; END IF;

  PERFORM 1 FROM v2.scheduler_claims c
    WHERE (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.request_id)=(s,g,target->>'planId',target->>'taskId',request_key)
      AND (c.run_id,c.attempt_id,c.request_digest,c.lease_id,c.lease_epoch::text,c.session_id,c.worktree_id)
        =(target->>'executionRunId',claims->>'attemptId',claims->>'requestDigest',claims->>'leaseId',
          claims->>'leaseEpoch',payload->>'workerSession',payload->>'worktreeId')
      AND (c.plan_digest,c.approval_id,c.scope_epoch::text,c.verified_stop_digest,c.disposition)
        =(payload->>'planDigest',payload->>'approvalId',claims->>'scopeEpoch',claims->>'evidenceDigest','leased')
    FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM 1 FROM v2.leases l
    WHERE (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch::text,l.worktree_id,l.launch_intent)
      =(s,g,target->>'planId',target->>'taskId',target->>'executionRunId',claims->>'leaseId',
        claims->>'leaseEpoch',payload->>'worktreeId',claims->>'attemptId')
      AND l.scope_epoch::text=claims->>'scopeEpoch' AND l.launch_started
      AND l.body->'holder'=payload->'holder' AND l.state='released' AND l.body->>'state'='released'
    FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;

  IF EXISTS (SELECT 1 FROM v2.g5_publish_quarantines q
    WHERE (q.scope_id,q.goal_id,q.task_id)=(s,g,target->>'taskId')
      AND v2.g5_quarantine_fenced(q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest))
    OR EXISTS (SELECT 1 FROM v2.g5_logical_publish_effects e
      WHERE (e.scope_id,e.goal_id,e.task_id)=(s,g,target->>'taskId') AND NOT EXISTS (
        SELECT 1 FROM v2.g5_publish_effect_deliveries d
        WHERE (d.scope_id,d.goal_id,d.task_id,d.logical_run_id,d.effect_kind,d.target_digest)
          =(e.scope_id,e.goal_id,e.task_id,e.logical_run_id,e.effect_kind,e.target_digest)))
    OR EXISTS (SELECT 1 FROM v2.action_intents i
      WHERE (i.scope_id,i.goal_id,i.plan_id,i.task_id,i.run_id)=(s,g,target->>'planId',target->>'taskId',target->>'executionRunId')
        AND NOT EXISTS (SELECT 1 FROM v2.delivery_attempts d
          WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id)
            =(i.scope_id,i.goal_id,i.plan_id,i.task_id,i.run_id,i.action_id)))
    OR EXISTS (SELECT 1 FROM v2.delivery_attempts d LEFT JOIN LATERAL (
      SELECT r.status, bool_or(r.status='confirmed') OVER () AS saw_confirmation,
        bool_or(r.status='absent') OVER () AS saw_absence
      FROM v2.effect_receipts r
      WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)
        =(d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
      ORDER BY r.sequence DESC LIMIT 1
    ) latest ON true
      WHERE (d.scope_id,d.goal_id,d.task_id)=(s,g,target->>'taskId')
        -- The successor already inherited this exact predecessor's undelivered pull.
        AND ((COALESCE(latest.status,'unknown') NOT IN ('confirmed','absent')
          AND NOT (COALESCE(latest.status,'unknown')='unknown' AND NOT COALESCE(latest.saw_confirmation,false) AND EXISTS (
            SELECT 1 FROM v2.g5_publish_pull_successors p JOIN v2.scheduler_claims c
              USING (scope_id,goal_id,plan_id,task_id,request_id,request_digest,run_id,attempt_id)
            WHERE (p.scope_id,p.goal_id,p.plan_id,p.task_id,p.run_id,p.action_id,p.attempt_id)=
              (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
              AND (c.plan_id,c.disposition)=(target->>'planId','stopped_for_successor')
              AND c.run_id<>target->>'executionRunId'
              AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_effect_dispatches m WHERE
                (m.scope_id,m.goal_id,m.plan_id,m.task_id,m.run_id,m.action_id,m.attempt_id,m.effect_kind)=
                (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id,'pull')))))
          OR (latest.saw_confirmation AND (latest.saw_absence OR d.run_id=target->>'executionRunId')))) THEN
    RETURN NULL;
  END IF;

  UPDATE v2.scheduler_claims SET disposition='cancelled'
    WHERE (scope_id,goal_id,plan_id,task_id,request_id)=(s,g,target->>'planId',target->>'taskId',request_key);
  IF NOT FOUND THEN RETURN NULL; END IF;
  receipt_body := jsonb_build_object('version',1,'status','cancelled','action',claims->>'action',
    'owner',claims->'owner','environmentId',claims->>'environmentId','policyDigest',claims->>'policyDigest',
    'proofDigest',proof,'path',target,'attemptId',claims->>'attemptId','requestId',request_key,
    'requestDigest',claims->>'requestDigest','leaseId',claims->>'leaseId','leaseEpoch',claims->'leaseEpoch',
    'scopeEpoch',claims->'scopeEpoch','evidenceDigest',claims->>'evidenceDigest','from','leased','to','cancelled');
  INSERT INTO v2.stopped_claim_releases (scope_id,request_id,proof_digest,receipt) VALUES (s,request_key,proof,receipt_body);
  RETURN receipt_body;
END $$;
ALTER FUNCTION v2.release_stopped_claim(text,jsonb,v2.digest,v2.digest) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.release_stopped_claim(text,jsonb,v2.digest,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.release_stopped_claim(text,jsonb,v2.digest,v2.digest) TO v2_app;

-- Reuse the two-command grant envelope and its deferred inbox/receipt checks.
-- Only the new action uses a signed base revision instead of the pre-plan create cursor.
CREATE OR REPLACE FUNCTION v2.preplan_close_grant_allows(grant_key text,goal_key text,command_key text,request_hash text,
  correlation text,expected_revision bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.preplan_close_issuances r
    WHERE (r.scope_id,r.grant_id,r.goal_id,r.proof_digest)=(v2.selected_scope(),grant_key,goal_key,correlation)
      AND v2.g5_preplan_close_actor(r.scope_id)
      AND (r.claims#>>'{owner,actorId}',r.claims#>>'{owner,principalId}',r.claims->>'environmentId',
        COALESCE(r.claims->>'policyDigest',r.claims->>'fromPolicyDigest'))
        =(v2.setting('actor'),v2.setting('principal'),v2.setting('environment'),v2.setting('policy'))
      AND CASE expected_revision - COALESCE((r.claims->>'revision')::bigint,1)
        WHEN 0 THEN (command_key,request_hash)=(r.cancel_binding->>'commandId',r.cancel_binding->>'requestHash')
        WHEN 1 THEN (command_key,request_hash)=(r.finish_binding->>'commandId',r.finish_binding->>'requestHash')
        ELSE false END)
$$;

CREATE FUNCTION v2.authorize_unadmitted_close(s text,payload jsonb,proof v2.digest,attestation v2.digest,closing boolean)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
DECLARE
  claims jsonb := payload->'claims';
  g v2.id := claims#>>'{path,goalId}';
  head record;
  saved v2.preplan_close_issuances;
  policy_id text;
  base_revision bigint;
  at_time timestamptz := date_trunc('milliseconds',clock_timestamp());
  until_time timestamptz;
  grant_key v2.id := 'g5-preplan-close-' || proof;
  cancel_id text;
  finish_id text;
  command_base jsonb;
BEGIN
  IF NOT v2.g5_owner_recovery_actor(s,payload->>'ownerSession',payload->>'ownerKeyDigest') OR proof IS NULL OR attestation IS NULL OR closing IS NULL
    OR (claims->>'action',v2.json_scope(claims#>'{path,scope}'),claims#>>'{owner,actorId}',claims#>>'{owner,principalId}',
      claims->>'environmentId',claims->>'policyDigest',claims->>'scopeEpoch')
      IS DISTINCT FROM ('close-unadmitted-goal'::text,s,v2.setting('actor'),v2.setting('principal'),
        v2.setting('environment'),v2.setting('policy'),v2.setting('epoch'))
    OR sha256(decode(attestation,'hex')) IS DISTINCT FROM sha256(decode(v2.preplan_close_attestation(payload,proof),'hex')) THEN
    RETURN NULL;
  END IF;

  SELECT payload->>'policyId' INTO policy_id FROM v2.deployment WHERE singleton
    AND (environment_id,policy_digest)=(claims->>'environmentId',claims->>'policyDigest');
  IF policy_id IS NULL THEN RETURN NULL; END IF;
  base_revision := (claims->>'revision')::bigint;
  SELECT h.plan_id,h.revision,h.sequence,h.scope_epoch,h.admission_open,h.workflow_sequence,h.workflow_phase,h.workflow_key,
    h.workflow_lineage,h.recovery_generation,h.workflow_token,h.workflow_fenced,h.workflow_terminal_pending,
    h.workflow_block,h.workflow_resume_sequence,h.workflow_needs_reconciliation,h.intake_digest,h.recovery_readback,
    h.workflow_wait,h.workflow_approval_requested,h.preplan_close_digest INTO head FROM v2.goal_heads h JOIN v2.goals goal USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id,goal.owner_actor,goal.owner_id)=(s,g,v2.setting('actor'),v2.setting('principal'))
      AND goal.body->>'environmentId'=claims->>'environmentId' FOR UPDATE OF h;
  IF NOT FOUND OR (head.plan_id,head.scope_epoch::text,head.workflow_key,head.workflow_lineage::text,head.recovery_generation::text)
    IS DISTINCT FROM (claims->>'planId',claims->>'scopeEpoch',claims->>'workflowKey',claims->>'lineage',claims->>'generation')
    OR head.admission_open OR head.workflow_fenced OR head.intake_digest IS NOT NULL OR head.workflow_block IS NOT NULL
    OR head.recovery_readback IS NOT NULL OR head.workflow_resume_sequence IS NOT NULL OR head.workflow_wait IS NOT NULL THEN
    RETURN NULL;
  END IF;

  SELECT * INTO saved FROM v2.preplan_close_issuances r WHERE (r.scope_id,r.goal_id)=(s,g);
  IF FOUND THEN
    IF (saved.proof_digest,saved.claims,head.preplan_close_digest) IS DISTINCT FROM (proof,claims,proof) THEN
      RETURN NULL;
    END IF;
    IF NOT closing THEN
      IF (head.revision,head.sequence,head.workflow_sequence,head.workflow_phase)
        IS DISTINCT FROM (base_revision+1,base_revision+1,base_revision+1,'cancelling') THEN
        IF NOT EXISTS (SELECT 1 FROM v2.inbox i WHERE (i.scope_id,i.goal_id,i.command_id,i.request_hash)
          =(s,g,saved.finish_binding->>'commandId',saved.finish_binding->>'requestHash')) THEN RETURN NULL; END IF;
      ELSIF saved.expires_at <= at_time THEN
        until_time := at_time + interval '5 minutes';
        UPDATE v2.grants SET expires_at=until_time,
          body=jsonb_set(body,'{expiresAt}',to_jsonb(to_char(until_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')))
          WHERE (scope_id,grant_id,revision,revoke_epoch)=(s,saved.grant_id,1,0);
        IF NOT FOUND THEN RETURN NULL; END IF;
        UPDATE v2.preplan_close_issuances SET expires_at=until_time WHERE (scope_id,goal_id)=(s,g);
      END IF;
    END IF;
    RETURN jsonb_build_object('grantId',saved.grant_id,'revision',1,'revokeEpoch',0);
  END IF;

  -- Commands and the workflow admission activity both lock this head before validating their revision.
  -- An outbox 'admitted' event is durable even if admission was subsequently closed or never projected.
  IF NOT closing OR head.preplan_close_digest IS NOT NULL OR head.workflow_terminal_pending
    OR head.workflow_needs_reconciliation OR NOT head.workflow_approval_requested
    OR (head.revision,head.sequence,head.workflow_sequence,head.workflow_phase,head.workflow_token)
      IS DISTINCT FROM (base_revision,base_revision,(claims#>>'{cursor,sequence}')::bigint,'awaiting_approval',claims#>>'{cursor,token}')
    OR NOT COALESCE((SELECT (a.approval_id,a.plan_digest,a.body->>'decision',a.body->>'scopeEpoch',
      a.body#>>'{owner,actorId}',a.body#>>'{owner,principalId}')
      =(claims->>'approvalId',claims->>'planDigest','approve',claims->>'scopeEpoch',v2.setting('actor'),v2.setting('principal'))
      FROM v2.approvals a WHERE (a.scope_id,a.goal_id,a.plan_id)=(s,g,head.plan_id) AND a.task_id IS NULL
        AND a.body->>'decision' IN ('approve','reject') ORDER BY a.decision_sequence DESC LIMIT 1),false)
    OR NOT EXISTS (SELECT 1 FROM v2.plan_versions p WHERE (p.scope_id,p.goal_id,p.plan_id,p.digest)
      =(s,g,claims->>'planId',claims->>'planDigest'))
    OR NOT (EXISTS (SELECT 1 FROM v2.owner_run_requirements r WHERE (r.scope_id,r.goal_id,r.approval_id)=(s,g,claims->>'approvalId'))
      OR EXISTS (SELECT 1 FROM v2.owner_review_responses r WHERE (r.scope_id,r.goal_id)=(s,g)
        AND (r.body->>'approvalId',r.body->>'kind',r.body->>'runRequired')=(claims->>'approvalId','approval','true')))
    OR EXISTS (SELECT 1 FROM v2.owner_review_responses r WHERE (r.scope_id,r.goal_id)=(s,g)
      AND (r.body->>'approvalId',r.body->>'kind')=(claims->>'approvalId','run'))
    OR EXISTS (SELECT 1 FROM v2.outbox o WHERE (o.scope_id,o.goal_id)=(s,g) AND o.workflow_control->>'kind'='admitted')
    OR EXISTS (SELECT 1 FROM v2.workflow_steps w WHERE (w.scope_id,w.goal_id)=(s,g) AND w.phase IN ('executing','verifying'))
    OR EXISTS (SELECT 1 FROM v2.scheduler_claims c WHERE (c.scope_id,c.goal_id)=(s,g))
    OR EXISTS (SELECT 1 FROM v2.executions e WHERE (e.scope_id,e.goal_id)=(s,g))
    OR EXISTS (SELECT 1 FROM v2.leases l WHERE (l.scope_id,l.goal_id)=(s,g))
    OR EXISTS (SELECT 1 FROM v2.delivery_attempts d WHERE (d.scope_id,d.goal_id)=(s,g))
    OR EXISTS (SELECT 1 FROM v2.g5_logical_publish_effects e WHERE (e.scope_id,e.goal_id)=(s,g))
    OR EXISTS (SELECT 1 FROM v2.g5_publish_quarantines q WHERE (q.scope_id,q.goal_id)=(s,g)
      AND v2.g5_quarantine_fenced(q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest)) THEN
    RETURN NULL;
  END IF;

  until_time := least(at_time + interval '5 minutes',date_trunc('milliseconds',(claims->>'expiresAt')::timestamptz));
  IF until_time <= at_time THEN RETURN NULL; END IF;
  cancel_id := v2.g5_canonical_digest(jsonb_build_object('proofDigest',proof,'operation','cancel'));
  finish_id := v2.g5_canonical_digest(jsonb_build_object('proofDigest',proof,'operation','finish_cancel'));
  command_base := jsonb_build_object('kind','goal_control','path',claims->'path','correlationId',proof);

  PERFORM v2.store_policy_grant(v2.policy_grant_row(jsonb_build_object(
    'version',1,'kind','direct','grantId',grant_key,'revision',1,'revokeEpoch',0,'policyVersion',policy_id,
    'grantor',claims->'owner','grantee',claims->'owner','granteeScope',claims#>'{path,scope}','delegationAllowed',false,
    'issuedAt',to_char(at_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'expiresAt',to_char(until_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'capability',jsonb_build_object('version',1,'capabilityId','g5-close-unadmitted','action','control','purpose','execution',
      'exportAllowed',false,'resource',jsonb_build_object('kind','goal','resourceId',g,'scope',claims#>'{path,scope}')))));

  INSERT INTO v2.preplan_close_issuances VALUES (s,g,proof,'{}',grant_key,claims,at_time,until_time,
    jsonb_build_object('commandId',cancel_id,'requestHash',v2.g5_canonical_digest(command_base ||
      jsonb_build_object('commandId',cancel_id,'eventId',cancel_id,'expectedRevision',base_revision,
        'control',jsonb_build_object('kind','cancel','confirmed',true,'reason',claims->'reason')))),
    jsonb_build_object('commandId',finish_id,'requestHash',v2.g5_canonical_digest(command_base ||
      jsonb_build_object('commandId',finish_id,'eventId',finish_id,'expectedRevision',base_revision+1,
        'control',jsonb_build_object('kind','finish_cancel','evidence',claims->'evidence')))));
  UPDATE v2.goal_heads SET preplan_close_digest=proof WHERE (scope_id,goal_id)=(s,g);
  RETURN jsonb_build_object('grantId',grant_key,'revision',1,'revokeEpoch',0);
END $$;
ALTER FUNCTION v2.authorize_unadmitted_close(text,jsonb,v2.digest,v2.digest,boolean) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.authorize_unadmitted_close(text,jsonb,v2.digest,v2.digest,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.authorize_unadmitted_close(text,jsonb,v2.digest,v2.digest,boolean) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
