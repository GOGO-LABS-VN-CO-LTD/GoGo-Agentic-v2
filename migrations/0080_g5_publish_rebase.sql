-- A neutral base refresh keeps the approved plan and action. The publish writer accepts the
-- refreshed base only from a decision recorded by the control session, under its Goal lock.
CREATE POLICY g5_publication_decision_read ON v2.replan_decisions FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'dispatch'));

-- The execution login shares the worker's membership, so its rows prove nothing about a verified refresh.
-- It records no replan decision at all. Every other writer gets its source stamped by the database:
-- only the pilot control session, which runs the command that verified the evidence, is marked.
CREATE POLICY g5_exec_decision_denied ON v2.replan_decisions AS RESTRICTIVE FOR INSERT TO v2_app
  WITH CHECK (session_user<>'g5_exec_app');
ALTER TABLE v2.replan_decisions ADD COLUMN g5_control_recorded boolean NOT NULL DEFAULT false;

CREATE FUNCTION v2.stamp_replan_decision_source() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  -- The caller's value is discarded.
  NEW.g5_control_recorded := false;
  IF session_user='g5_control' THEN
    NEW.g5_control_recorded := pg_has_role(session_user,'v2_runtime_admin','SET');
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION v2.stamp_replan_decision_source() FROM PUBLIC;
CREATE TRIGGER replan_decision_source BEFORE INSERT OR UPDATE ON v2.replan_decisions
  FOR EACH ROW EXECUTE FUNCTION v2.stamp_replan_decision_source();

-- A marked decision is the report of a replan command committed by the same actor in the same transaction.
CREATE FUNCTION v2.check_g5_replan_decision_command() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF NEW.g5_control_recorded AND NOT EXISTS (SELECT 1 FROM v2.inbox i
      WHERE (i.scope_id,i.goal_id)=(NEW.scope_id,NEW.goal_id)
        AND (i.actor_id,i.principal_id)=(v2.setting('actor'),v2.setting('principal'))
        AND i.body->>'kind'='replan' AND i.body#>>'{reference,evidenceId}'=NEW.decision_id::text) THEN
    RAISE EXCEPTION 'g5_replan_decision_command_mismatch' USING ERRCODE='23514';
  END IF;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION v2.check_g5_replan_decision_command() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER g5_replan_decision_matches_command AFTER INSERT ON v2.replan_decisions
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION v2.check_g5_replan_decision_command();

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
          -- The write keeps that base, or uses the base of the latest neutral refresh of this task
          -- that the control session recorded. A decision from any other source cannot move the base.
          AND (task->>'baseRevision'=publish_write->>'baseSha'
            OR publish_write->>'baseSha'=(SELECT d.body->>'refreshedRevision' FROM v2.replan_decisions d
              WHERE (d.scope_id,d.goal_id,d.plan_id)=(target_scope,target_goal,target_plan)
                AND d.g5_control_recorded
                AND d.body->>'impact'='neutral' AND d.body ? 'triggerDigests'
                AND (d.body->'affectedTaskIds') ? target_task::text
              ORDER BY (d.body->>'expectedRevision')::bigint DESC LIMIT 1))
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
