REVOKE INSERT ON v2.g5_verification_receipts FROM v2_provision;
DROP POLICY g5_verification_ingest ON v2.g5_verification_receipts;

-- The empty grant key preserves pre-upgrade receipts as history.
ALTER TABLE v2.g5_verification_receipts
  ADD COLUMN signed_claims jsonb,
  ADD COLUMN signature text,
  ADD COLUMN claims_digest v2.digest,
  ADD COLUMN signature_digest v2.digest,
  ADD COLUMN key_digest v2.digest,
  ADD COLUMN grant_key text GENERATED ALWAYS AS (coalesce(
    (signed_claims#>>'{check,grant,grantId}') || ':' ||
    (signed_claims#>>'{check,grant,revision}') || ':' ||
    (signed_claims#>>'{check,grant,revokeEpoch}'), '')) STORED,
  DROP CONSTRAINT g5_verification_receipts_pkey,
  ADD PRIMARY KEY (scope_id,goal_id,plan_id,task_id,run_id,check_id,exact_revision,grant_key),
  ADD CHECK (
    num_nonnulls(signed_claims,signature,claims_digest,signature_digest,key_digest) = 0 OR
    (num_nonnulls(signed_claims,signature,claims_digest,signature_digest,key_digest) = 5
      AND grant_key <> '' AND signed_claims->'check' IS NOT DISTINCT FROM body)
  );

CREATE POLICY g5_verification_ingest ON v2.g5_verification_receipts FOR INSERT TO v2_owner
  WITH CHECK (session_user='g5_check_ingest' AND v2.owned(scope_id,'dispatch') AND signed_claims IS NOT NULL);

GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.g5_verifier_grant_live(target_scope text,target_task text,check_body jsonb,environment text,policy text)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  SELECT v2.owned(target_scope,'dispatch') AND v2.setting('purpose')='execution' AND EXISTS (
    SELECT 1 FROM v2.deployment d JOIN v2.grants g ON g.issued_policy_digest=d.policy_digest
    JOIN v2.memberships m ON (m.scope_id,m.actor_id,m.principal_id)=(g.grantee_scope,g.grantee_actor,g.grantee_principal)
    WHERE d.singleton AND (d.environment_id,d.policy_digest)=(environment,policy)
      AND (g.scope_id,g.grantee_scope,g.resource_kind,g.resource_id,g.action,g.purpose)=
        (target_scope,target_scope,'task',target_task,'verify','verify')
      AND (g.grant_id::text,g.revision::text,g.revoke_epoch::text)=
        (check_body#>>'{grant,grantId}',check_body#>>'{grant,revision}',check_body#>>'{grant,revokeEpoch}')
      AND g.body=check_body->'grant' AND g.parent_id IS NULL AND g.capability_id ~ '^g5-pilot-[0-9a-f]{64}$'
      AND (m.actor_id,m.principal_id)=(check_body#>>'{verifiedBy,actorId}',check_body#>>'{verifiedBy,principalId}')
      AND m.active AND m.role='owner'
      AND g.issued_at<=clock_timestamp() AND g.expires_at>clock_timestamp()
      AND v2.live_grant(g.scope_id,g.grant_id,g.revision,g.revoke_epoch,g.grantee_actor,g.grantee_principal,
        g.grantee_scope,g.resource_kind,g.resource_id,g.action,g.purpose,g.capability_id,g.policy_version));
$$;
ALTER FUNCTION v2.g5_verifier_grant_live(text,text,jsonb,text,text) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.g5_verifier_grant_live(text,text,jsonb,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.g5_verifier_grant_live(text,text,jsonb,text,text) TO v2_owner,v2_app;

-- Only the isolated ingest login can attest that Node verified the pinned Ed25519
-- signature. No application, control or provisioning role can assert this result.
CREATE FUNCTION v2.record_g5_verification(claims jsonb,proof_signature text,verified_key v2.digest)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE check_body jsonb := claims->'check';
DECLARE check_path jsonb := check_body->'path';
DECLARE target_scope text := v2.json_scope(check_path->'scope');
DECLARE proof_hash text := v2.g5_canonical_digest(claims);
DECLARE receipt_grant_key text := (check_body#>>'{grant,grantId}') || ':' ||
  (check_body#>>'{grant,revision}') || ':' || (check_body#>>'{grant,revokeEpoch}');
DECLARE signature_bytes bytea;
BEGIN
  IF (session_user='g5_check_ingest'
      AND v2.owned(target_scope,'dispatch') AND v2.setting('purpose')='execution'
      AND v2.setting('role')='service' AND v2.setting('channel')='worker'
      AND claims->>'action'='record-verification' AND claims->>'environmentId'=v2.setting('environment')
      AND proof_signature ~ '^[A-Za-z0-9_-]{86}$'
      AND check_body#>>'{grant,capability,capabilityId}'='g5-pilot-' ||
        v2.g5_canonical_digest(jsonb_build_object(
          'version',1,'action','issue-grant','kind','verification',
          'environmentId',claims->'environmentId','policyDigest',v2.setting('policy'),
          'path',jsonb_build_object('scope',check_path->'scope','goalId',check_path->'goalId'),
          'planId',check_path->'planId','taskId',check_path->'taskId',
          'grantId',check_body#>'{grant,grantId}','grantee',check_body#>'{grant,grantee}',
          'issuedAt',check_body#>'{grant,issuedAt}','expiresAt',check_body#>'{grant,expiresAt}'))
      AND EXISTS (SELECT 1 FROM v2.g5_owner_key_pin p WHERE p.singleton
        AND (p.environment_id,p.spki_digest)=(v2.setting('environment'),verified_key))
      AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))) IS NOT TRUE THEN
    RAISE EXCEPTION 'verification_authority_denied' USING ERRCODE='42501';
  END IF;
  -- Revoke excludes the gate's shared lock. Serialize replay/conflict on this
  -- tuple before taking the wall-clock sample, including after a contended ingest.
  PERFORM pg_advisory_xact_lock(hashtextextended(v2.g5_canonical_digest(jsonb_build_array(
    check_path,check_body->'verificationCheckId',check_body->'exactRevision',receipt_grant_key)),443));
  IF v2.g5_verifier_grant_live(target_scope,check_path->>'taskId',check_body,
      v2.setting('environment'),v2.setting('policy')) IS NOT TRUE THEN
    RAISE EXCEPTION 'grant_unavailable' USING ERRCODE='42501';
  END IF;
  signature_bytes := decode(translate(proof_signature,'-_','+/') || '==','base64');
  INSERT INTO v2.g5_verification_receipts
    (scope_id,goal_id,plan_id,task_id,run_id,check_id,exact_revision,body,
      signed_claims,signature,claims_digest,signature_digest,key_digest)
  VALUES (target_scope,check_path->>'goalId',check_path->>'planId',check_path->>'taskId',check_path->>'executionRunId',
    check_body->>'verificationCheckId',check_body->>'exactRevision',check_body,
    claims,proof_signature,proof_hash,encode(sha256(signature_bytes),'hex'),verified_key)
  ON CONFLICT DO NOTHING;
  IF FOUND THEN RETURN; END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.g5_verification_receipts r
    WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.check_id,r.exact_revision,r.grant_key)=
      (target_scope,check_path->>'goalId',check_path->>'planId',check_path->>'taskId',check_path->>'executionRunId',
       check_body->>'verificationCheckId',check_body->>'exactRevision',receipt_grant_key)
      AND (r.signed_claims,r.signature,r.key_digest)=(claims,proof_signature,verified_key)) THEN
    RAISE EXCEPTION 'verification_conflict' USING ERRCODE='23505';
  END IF;
END $$;
REVOKE ALL ON FUNCTION v2.record_g5_verification(jsonb,text,v2.digest) FROM PUBLIC;

DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname='g5_check_ingest') THEN
    GRANT USAGE ON SCHEMA v2 TO g5_check_ingest;
    GRANT EXECUTE ON FUNCTION v2.record_g5_verification(jsonb,text,v2.digest),
      v2.lock_open_gate(text,text), v2.control_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text)
      TO g5_check_ingest;
    GRANT SELECT (singleton,environment_id,spki_digest,spki) ON v2.g5_owner_key_pin TO g5_check_ingest;
  END IF;
END $$;
CREATE POLICY g5_verification_key_read ON v2.g5_owner_key_pin FOR SELECT
  USING (session_user='g5_check_ingest');

CREATE OR REPLACE FUNCTION v2.g5_publish_verified(target_scope text,target_goal v2.id,target_plan v2.id,
  target_task v2.id,target_run v2.id,approved_plan v2.digest,head_sha text)
RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.plan_versions p, LATERAL jsonb_array_elements(p.body->'tasks') task
    WHERE (p.scope_id,p.goal_id,p.plan_id,p.digest)=(target_scope,target_goal,target_plan,approved_plan)
      AND task#>>'{path,taskId}'=target_task AND jsonb_typeof(task->'dod')='array'
      AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(task->'dod') check_spec
        WHERE NOT EXISTS (SELECT 1 FROM v2.g5_verification_receipts r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.check_id,r.exact_revision)=
            (target_scope,target_goal,target_plan,target_task,target_run,check_spec->>'verificationCheckId',head_sha)
          AND r.signed_claims->>'environmentId'=v2.setting('environment') AND r.body->>'result'='pass'
          AND v2.g5_verifier_grant_live(r.scope_id,r.task_id,r.body,v2.setting('environment'),v2.setting('policy')))));
$$;

CREATE OR REPLACE FUNCTION v2.write_g5_publish_effect(target_scope text,target_goal v2.id,target_plan v2.id,target_task v2.id,
  target_run v2.id,target_action v2.id,target_attempt v2.id,target_request v2.id,local_intent v2.digest,head_sha text,bound_request jsonb,publish_target jsonb,
  logical_run v2.id,target_kind text,target_hash v2.digest,logical_intent v2.digest,approved_input v2.digest,
  approval_policy text,dispatch boolean)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE claim v2.scheduler_claims;
DECLARE logical v2.g5_logical_publish_effects;
DECLARE delivery v2.g5_publish_effect_deliveries;
DECLARE publish_write jsonb := bound_request->'write';
DECLARE head_ref text := 'refs/heads/g5/' || target_action;
BEGIN
  IF (v2.owned(target_scope,'dispatch') AND v2.setting('role')='service' AND v2.setting('channel')='worker'
      AND v2.setting('purpose')='execution' AND target_kind IN ('push','pull') AND approval_policy IS NOT NULL) IS NOT TRUE THEN
    RAISE EXCEPTION 'g5_publish_authority_denied' USING ERRCODE='42501';
  END IF;
  claim := v2.lock_g5_publication(target_scope,target_goal,target_plan,target_task,target_request,target_attempt,true);
  IF claim.run_id IS DISTINCT FROM target_run THEN RETURN false; END IF;
  IF (v2.g5_canonical_digest(bound_request)=claim.request_digest AND
      v2.g5_canonical_digest(jsonb_build_object('repositoryId',publish_target->'repositoryId','key',publish_write->'key'))=target_action
      AND v2.g5_canonical_digest(jsonb_build_object('repositoryId',publish_target->'repositoryId','ref',head_ref)
        || CASE WHEN target_kind='pull' THEN jsonb_build_object('base',publish_write->'baseRef') ELSE '{}'::jsonb END)=target_hash
      AND v2.g5_canonical_digest(jsonb_build_object('planDigest',claim.plan_digest,'approvedInputDigest',approved_input,
        'target',publish_target,'baseRef',publish_write->'baseRef','baseSha',publish_write->'baseSha',
        'head',head_ref,'files',jsonb_build_array(publish_write->'file')))=logical_intent) IS NOT TRUE THEN RETURN false; END IF;

  PERFORM 1 FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
    JOIN v2.plan_versions p ON (p.scope_id,p.goal_id,p.plan_id,p.digest)=(h.scope_id,h.goal_id,h.plan_id,claim.plan_digest)
    JOIN LATERAL (SELECT a.* FROM v2.approvals a
      WHERE (a.scope_id,a.goal_id,a.plan_id)=(p.scope_id,p.goal_id,p.plan_id)
        AND a.task_id IS NULL AND a.body->>'decision' IN ('approve','reject')
      ORDER BY a.decision_sequence DESC LIMIT 1) a ON true
    WHERE (h.scope_id,h.goal_id,h.scope_epoch)=(target_scope,target_goal,claim.scope_epoch)
      AND ('goal-' || h.workflow_key)=logical_run
      AND (a.approval_id,a.plan_digest,a.body->>'decision')=(claim.approval_id,claim.plan_digest,'approve')
      AND (a.body#>>'{owner,actorId}',a.body#>>'{owner,principalId}')=(g.owner_actor,g.owner_id)
      AND a.body->>'scopeEpoch'=claim.scope_epoch::text
      AND a.body->>'planRevision'=p.revision::text
      AND a.body->>'effectiveConfigDigest'=p.body->>'effectiveConfigDigest'
      AND a.body->>'grantSnapshotDigest'=p.body->>'grantSnapshotDigest'
      AND (a.body->>'decidedAt')::timestamptz<=statement_timestamp()
      AND (v2.control_grant(target_scope,a.body#>>'{authorization,grantId}',(a.body#>>'{authorization,revision}')::bigint,
        (a.body#>>'{authorization,revokeEpoch}')::bigint,g.owner_actor,g.owner_id,'approval',target_plan,
        'approve','owner-review',p.body->>'approvalCapabilityId',approval_policy,target_goal,target_plan,NULL)
        OR v2.covered_approval_grant(target_scope,target_goal,claim.plan_digest,claim.approval_id,
          a.body#>>'{authorization,grantId}',(a.body#>>'{authorization,revision}')::bigint,
          (a.body#>>'{authorization,revokeEpoch}')::bigint,g.owner_actor,g.owner_id,target_plan,
          p.body->>'approvalCapabilityId',approval_policy))
      AND (SELECT t.body->>'decision' FROM v2.approvals t
        WHERE (t.scope_id,t.goal_id,t.plan_id,t.task_id)=(target_scope,target_goal,target_plan,target_task)
          AND t.body->>'decision' IN ('approve','reject') ORDER BY t.decision_sequence DESC LIMIT 1) IS DISTINCT FROM 'reject'
      AND EXISTS (SELECT 1 FROM jsonb_array_elements(p.body->'tasks') task,
        LATERAL jsonb_array_elements(task->'allowedActions') action,
        LATERAL jsonb_array_elements(p.body#>'{planning,repositories}') repository
        WHERE task#>>'{path,taskId}'=target_task AND action->>'argumentsDigest'=approved_input
          AND action#>>'{capability,action}'='dispatch' AND action#>>'{capability,purpose}'='execution'
          AND action#>>'{capability,resource,kind}'='repository'
          AND action#>>'{capability,resource,resourceId}'=task->>'repositoryId'
          AND v2.json_scope(action#>'{capability,resource,scope}')=target_scope
          AND action#>'{capability,exportAllowed}'='false'::jsonb
          AND repository->>'repositoryId'=task->>'repositoryId'
          AND repository->>'installationId'=publish_target->>'installationId'
          -- The approved action always names the base the Owner approved.
          AND v2.g5_canonical_digest(jsonb_build_object('repositoryId',publish_target->'repositoryId',
            'file',publish_write->'file','baseSha',task->'baseRevision','baseRef',publish_write->'baseRef',
            'headPrefix','refs/heads/g5/'))=approved_input
          AND publish_write->>'baseSha'=COALESCE((SELECT d.body->>'refreshedRevision' FROM v2.replan_decisions d
            WHERE (d.scope_id,d.goal_id,d.plan_id)=(target_scope,target_goal,target_plan)
              AND d.g5_control_recorded AND d.body->>'impact'='neutral' AND d.body ? 'triggerDigests'
              AND (d.body->'affectedTaskIds') ? target_task::text
            ORDER BY (d.body->>'expectedRevision')::bigint DESC LIMIT 1), task->>'baseRevision')
          AND action#>>'{grant,grantId}' IS NOT NULL
          AND action#>>'{capability,capabilityId}' IS NOT NULL
          AND (v2.control_grant(target_scope,action#>>'{grant,grantId}',(action#>>'{grant,revision}')::bigint,
            (action#>>'{grant,revokeEpoch}')::bigint,v2.setting('actor'),v2.setting('principal'),
            'repository',task->>'repositoryId','dispatch','execution',action#>>'{capability,capabilityId}',NULL,NULL,NULL,NULL)
            OR v2.covered_builder_grant(target_scope,target_goal,claim.plan_digest,claim.approval_id,target_task,
              action#>>'{grant,grantId}',(action#>>'{grant,revision}')::bigint,(action#>>'{grant,revokeEpoch}')::bigint,
              v2.setting('actor'),v2.setting('principal'),'repository',task->>'repositoryId','dispatch',
              action#>>'{capability,capabilityId}') IS NOT NULL))
      AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantines q
        WHERE (q.scope_id,q.goal_id,q.task_id,q.action_id)=(target_scope,target_goal,target_task,target_action)
          AND v2.g5_quarantine_fenced(q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest))
      AND NOT EXISTS (SELECT 1 FROM v2.task_fences f
        WHERE (f.scope_id,f.goal_id,f.plan_id,f.task_id)=(target_scope,target_goal,target_plan,target_task))
      AND NOT EXISTS (SELECT 1 FROM v2.g5_attempt_cancellations x
        WHERE (x.scope_id,x.goal_id,x.plan_id,x.task_id,x.attempt_id)=(target_scope,target_goal,target_plan,target_task,target_attempt));
  IF NOT FOUND THEN RETURN false; END IF;

  PERFORM 1 FROM v2.delivery_attempts d JOIN v2.action_intents i USING (scope_id,goal_id,plan_id,task_id,run_id,action_id)
    WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id,d.lease_id,d.lease_epoch)=
      (target_scope,target_goal,target_plan,target_task,target_run,target_action,target_attempt,claim.lease_id,claim.lease_epoch)
      AND d.g5_publish_fenced AND d.body->>'kind'='g5_publish'
      AND (d.body->>'intent',d.body->>'sha',i.body->>'intent',i.body->>'sha')=(local_intent,head_sha,local_intent,head_sha)
    FOR UPDATE OF d;
  IF NOT FOUND THEN RETURN false; END IF;
  logical := ROW(target_scope,target_goal,logical_run,target_task,target_kind,target_hash,logical_intent);
  delivery := ROW(target_scope,target_goal,target_plan,target_task,target_run,target_action,target_attempt,
    logical_run,target_kind,target_hash,logical_intent);

  IF NOT dispatch THEN
    IF EXISTS (SELECT 1 FROM v2.g5_publish_effect_deliveries d WHERE
      (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id,d.effect_kind)=
      (target_scope,target_goal,target_plan,target_task,target_run,target_action,target_attempt,target_kind)
      AND d<>delivery) THEN RETURN false; END IF;
    INSERT INTO v2.g5_logical_publish_effects SELECT (logical).* ON CONFLICT DO NOTHING;
    IF NOT EXISTS (SELECT 1 FROM v2.g5_logical_publish_effects e WHERE e=logical) THEN RETURN false; END IF;
    INSERT INTO v2.g5_publish_effect_deliveries SELECT (delivery).* ON CONFLICT DO NOTHING;
    RETURN EXISTS (SELECT 1 FROM v2.g5_publish_effect_deliveries d WHERE d=delivery);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.g5_publish_effect_deliveries d WHERE d=delivery)
    OR EXISTS (SELECT 1 FROM v2.g5_publish_effect_dispatches m WHERE
      (m.scope_id,m.goal_id,m.plan_id,m.task_id,m.run_id,m.action_id,m.attempt_id,m.effect_kind)=
      (target_scope,target_goal,target_plan,target_task,target_run,target_action,target_attempt,target_kind)) THEN RETURN false; END IF;
  IF NOT v2.g5_publish_verified(target_scope,target_goal,target_plan,target_task,target_run,claim.plan_digest,head_sha) THEN
    RAISE EXCEPTION 'g5_publish_verification_required' USING ERRCODE='42501';
  END IF;
  INSERT INTO v2.g5_publish_dispatches VALUES
    (target_scope,target_goal,target_plan,target_task,target_run,target_action,target_attempt)
    ON CONFLICT DO NOTHING;
  -- An older coarse push marker is already uncertain. The same marker may
  -- legitimately cover a pull after its push (or be introduced by a pull-only successor).
  IF target_kind='push' AND NOT FOUND THEN RETURN false; END IF;
  INSERT INTO v2.g5_publish_effect_dispatches VALUES
    (target_scope,target_goal,target_plan,target_task,target_run,target_action,target_attempt,target_kind)
    ON CONFLICT DO NOTHING;
  RETURN FOUND;
END $$;
