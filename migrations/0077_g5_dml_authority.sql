-- The trigger applies to inherited logins as well as SET ROLE sessions.
CREATE OR REPLACE FUNCTION v2.guard_pilot_dispatch_state() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF session_user='g5_migrate' AND current_user='v2_owner' THEN RETURN NEW; END IF;
  -- Only the control definer may retire a closed critic observation.
  IF TG_OP='UPDATE' AND TG_TABLE_NAME='pilot_critic_turns' THEN
    IF current_user='v2_owner' AND session_user='g5_control'
      AND OLD.dispatch_state IS DISTINCT FROM 'absent' AND NEW.dispatch_state='absent'
      AND OLD.lease_closed AND OLD.observation IS NOT NULL AND OLD.session_id IS NULL
      AND (to_jsonb(OLD)-ARRAY['dispatch_state','attempt','granted_at'])=
          (to_jsonb(NEW)-ARRAY['dispatch_state','attempt','granted_at']) THEN
      NEW.attempt := COALESCE(OLD.attempt,1);
      NEW.granted_at := COALESCE(OLD.granted_at,OLD.started_at);
      RETURN NEW;
    END IF;
  END IF;
  IF (TG_OP='INSERT' AND NEW.dispatch_state IS NOT NULL AND NEW.dispatch_state<>'pending')
      OR (TG_OP='UPDATE' AND (
        (OLD.attempt,OLD.granted_at) IS DISTINCT FROM (NEW.attempt,NEW.granted_at)
        OR (OLD.dispatch_state IS DISTINCT FROM NEW.dispatch_state AND (
          OLD.dispatch_state IS DISTINCT FROM 'pending'
          OR NEW.dispatch_state IS NULL OR NEW.dispatch_state NOT IN ('dispatched','absent')
          OR (NEW.dispatch_state='dispatched' AND (OLD.lease_expires_at<=clock_timestamp() OR OLD.observation IS NOT NULL))
          OR (NEW.dispatch_state='absent' AND (OLD.lease_expires_at>clock_timestamp() OR OLD.observation IS NOT NULL))))))
      OR (NEW.dispatch_state='absent' AND NEW.observation IS NOT NULL
        AND (TG_OP='INSERT' OR OLD.dispatch_state IS DISTINCT FROM 'absent')) THEN
    RAISE EXCEPTION 'pilot_dispatch_state_conflict' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;

-- The authenticated caller decrypts and verifies the observation before presenting its exact bytes.
CREATE POLICY pilot_critic_retire ON v2.pilot_critic_turns TO v2_owner USING (
  session_user='g5_control' AND v2.owned(scope_id,'dispatch') AND v2.setting('purpose')='reason'
  AND v2.setting('role')='service' AND v2.setting('channel')='worker'
  AND (actor_id,principal_id)=(v2.setting('actor'),v2.setting('principal'))
);
CREATE FUNCTION v2.retire_pilot_critic(target_scope text,target_goal v2.id,target_invocation v2.id,observation_bytes text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE plaintext jsonb := observation_bytes::jsonb;
BEGIN
  IF (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
      AND v2.owned(target_scope,'dispatch') AND v2.setting('purpose')='reason'
      AND v2.setting('role')='service' AND v2.setting('channel')='worker'
      AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))
      AND plaintext->'neverStarted'='true'::jsonb AND NOT plaintext ? 'startFenceDenied') IS NOT TRUE THEN
    RETURN false;
  END IF;
  UPDATE v2.pilot_critic_turns SET dispatch_state='absent'
    WHERE (scope_id,goal_id,invocation_id)=(target_scope,target_goal,target_invocation)
      AND dispatch_state IS DISTINCT FROM 'absent' AND lease_closed AND session_id IS NULL
      AND observation->>'digest'=encode(sha256(convert_to(observation_bytes,'UTF8')),'hex');
  RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION v2.retire_pilot_critic(text,v2.id,v2.id,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.retire_pilot_critic(text,v2.id,v2.id,text) TO v2_app;

REVOKE INSERT ON v2.g5_logical_publish_effects,v2.g5_publish_effect_deliveries,v2.g5_publish_effect_dispatches,
  v2.g5_abandon_decisions,v2.g5_publish_quarantine_resolutions,v2.g5_publish_absences,v2.g5_publish_pull_successors,
  v2.g5_publish_quarantines,v2.g5_publish_adopted_receipts,v2.g5_publish_push_readbacks,v2.g5_publish_pull_readbacks FROM v2_app;

DROP POLICY scope_append ON v2.g5_logical_publish_effects;
DROP POLICY scope_append ON v2.g5_publish_effect_deliveries;
DROP POLICY scope_append ON v2.g5_publish_effect_dispatches;
DROP POLICY g5_abandon_owner ON v2.g5_abandon_decisions;
DROP POLICY quarantine_resolution_owner_insert ON v2.g5_publish_quarantine_resolutions;
DROP POLICY publish_absence_write ON v2.g5_publish_absences;
DROP POLICY recovery_append ON v2.g5_publish_pull_successors;
DROP POLICY recovery_append ON v2.g5_publish_quarantines;
DROP POLICY recovery_append ON v2.g5_publish_adopted_receipts;
DROP POLICY push_readback_write ON v2.g5_publish_push_readbacks;
DROP POLICY pull_readback_write ON v2.g5_publish_pull_readbacks;

CREATE FUNCTION v2.g5_control_reader(target_scope text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
  SELECT (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
    AND v2.owned(target_scope,'dispatch') AND v2.setting('role')='service'
    AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution') IS TRUE
$$;
REVOKE ALL ON FUNCTION v2.g5_control_reader(text) FROM PUBLIC;

CREATE FUNCTION v2.g5_canonical_digest(value jsonb) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
  SELECT encode(sha256(convert_to(v2.brain_registry_canonical_json(value),'UTF8')),'hex')
$$;
REVOKE ALL ON FUNCTION v2.g5_canonical_digest(jsonb) FROM PUBLIC;

-- Shared lock and binding checks for publication. A reader can inspect a stopped
-- delivery. Dispatch requires a live lease and an admitted Goal.
CREATE POLICY g5_publication_approval_read ON v2.approvals FOR SELECT TO v2_owner USING (v2.owned(scope_id,'dispatch'));
CREATE POLICY g5_publication_intent_read ON v2.action_intents FOR SELECT TO v2_owner USING (v2.owned(scope_id,'dispatch'));

CREATE FUNCTION v2.lock_g5_publication(target_scope text,target_goal v2.id,target_plan v2.id,target_task v2.id,
  target_request v2.id,target_attempt v2.id,writer boolean)
RETURNS v2.scheduler_claims LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp SET lock_timeout='10s' AS $$
DECLARE claim v2.scheduler_claims;
BEGIN
  IF v2.lock_open_gate(v2.setting('watermark'),v2.setting('head')) IS NOT TRUE THEN RETURN NULL; END IF;
  -- The worker already holds the Goal row FOR SHARE in its lease mutation. A stronger lock here
  -- would wait behind every other session sharing the row. Owner commands still exclude it.
  IF writer THEN
    PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id,h.plan_id)=(target_scope,target_goal,target_plan)
      AND h.admission_open AND h.workflow_phase='executing' AND h.intake_digest IS NULL
      AND h.sequence=h.workflow_sequence AND COALESCE(h.workflow_resume_sequence,0)<=h.workflow_sequence
      AND NOT (h.workflow_fenced OR h.workflow_needs_reconciliation OR h.workflow_terminal_pending)
      AND h.recovery_readback IS NULL
      FOR SHARE;
  ELSE
    PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id,h.plan_id)=(target_scope,target_goal,target_plan)
      FOR UPDATE;
  END IF;
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT c.* INTO claim FROM v2.scheduler_claims c WHERE
    (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.request_id,c.attempt_id,c.session_id)=
    (target_scope,target_goal,target_plan,target_task,target_request,target_attempt,v2.setting('session'))
    AND (c.disposition='leased' OR NOT writer AND c.disposition IN ('stopped_for_successor','succeeded'))
    FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM 1 FROM v2.leases l WHERE
    (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch,l.worktree_id,l.launch_intent)=
    (claim.scope_id,claim.goal_id,claim.plan_id,claim.task_id,claim.run_id,claim.lease_id,claim.lease_epoch,claim.worktree_id,claim.attempt_id)
    AND l.launch_started AND l.scope_epoch=claim.scope_epoch
    AND (l.body#>>'{holder,actorId}',l.body#>>'{holder,principalId}')=(v2.setting('actor'),v2.setting('principal'))
    AND (l.state='held' AND (NOT writer OR l.expires_at>clock_timestamp())
      OR NOT writer AND l.state='released')
    FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN claim;
END $$;
REVOKE ALL ON FUNCTION v2.lock_g5_publication(text,v2.id,v2.id,v2.id,v2.id,v2.id,boolean) FROM PUBLIC;

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['g5_logical_publish_effects','g5_publish_effect_deliveries','g5_publish_effect_dispatches',
    'g5_publish_absences','g5_publish_pull_successors','g5_publish_quarantines','g5_publish_adopted_receipts',
    'g5_publish_push_readbacks','g5_publish_pull_readbacks']
  LOOP
    EXECUTE format('CREATE POLICY g5_authority_read ON v2.%I FOR SELECT TO v2_owner USING (v2.owned(scope_id,''dispatch''))',relation);
    EXECUTE format('CREATE POLICY g5_authority_insert ON v2.%I FOR INSERT TO v2_owner
      WITH CHECK (v2.owned(scope_id,''dispatch'') AND v2.setting(''purpose'')=''execution''
        AND v2.setting(''role'')=''service'' AND v2.setting(''channel'')=''worker'')',relation);
  END LOOP;
END $$;

CREATE FUNCTION v2.lock_g5_owner(target_scope text,target_goal v2.id,grant_key v2.id,grant_revision v2.counter,grant_epoch v2.counter)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
      AND v2.owned(target_scope,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli'
      AND v2.setting('purpose')='execution' AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))) IS NOT TRUE
      OR NOT EXISTS (SELECT 1 FROM v2.policy_caller_grants(target_scope,grant_key,grant_revision,grant_epoch,
        'goal',target_goal,'goal.control.owner')) THEN
    RETURN false;
  END IF;
  PERFORM 1 FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id,g.owner_actor,g.owner_id)=(target_scope,target_goal,v2.setting('actor'),v2.setting('principal'))
    FOR UPDATE OF h;
  RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION v2.lock_g5_owner(text,v2.id,v2.id,v2.counter,v2.counter) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.policy_caller_grants(text,text,bigint,bigint,text,text,text) TO v2_owner;

CREATE TABLE v2.g5_publish_adoption_proofs (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  evidence_digest v2.digest NOT NULL,
  receipt_digest v2.digest NOT NULL,
  readback_digest v2.digest NOT NULL,
  PRIMARY KEY (scope_id,goal_id,task_id,action_id,evidence_digest),
  FOREIGN KEY (scope_id,goal_id,task_id,action_id,evidence_digest) REFERENCES v2.g5_publish_quarantines
);
ALTER TABLE v2.g5_publish_adoption_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_publish_adoption_proofs FORCE ROW LEVEL SECURITY;
CREATE POLICY g5_proof_read ON v2.g5_publish_adoption_proofs FOR SELECT TO v2_app,v2_owner
  USING (v2.owned(scope_id,'dispatch') OR
    v2.owned(scope_id,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli'
      AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)=
        (g5_publish_adoption_proofs.scope_id,g5_publish_adoption_proofs.goal_id,v2.setting('actor'),v2.setting('principal'))));
CREATE POLICY g5_proof_insert ON v2.g5_publish_adoption_proofs FOR INSERT TO v2_owner
  WITH CHECK (v2.g5_control_reader(scope_id));
GRANT SELECT ON v2.g5_publish_adoption_proofs TO v2_app;

CREATE POLICY g5_resolution_insert ON v2.g5_publish_quarantine_resolutions FOR INSERT TO v2_owner
  WITH CHECK (v2.owned(scope_id,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli');

CREATE FUNCTION v2.resolve_g5_quarantine(target_scope text,target_goal v2.id,evidence v2.digest,
  decision text,command_key v2.id,reason_text text,proof_task v2.id,proof_action v2.id,
  readback v2.digest,receipt v2.digest,grant_key v2.id,grant_revision v2.counter,grant_epoch v2.counter)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE quarantine v2.g5_publish_quarantines;
DECLARE prior v2.g5_publish_quarantine_resolutions;
BEGIN
  IF NOT v2.lock_g5_owner(target_scope,target_goal,grant_key,grant_revision,grant_epoch) THEN
    RAISE EXCEPTION 'quarantine_owner_required' USING ERRCODE='42501';
  END IF;
  SELECT q.* INTO quarantine FROM v2.g5_publish_quarantines q
    WHERE (q.scope_id,q.goal_id,q.evidence_digest)=(target_scope,target_goal,evidence);
  IF NOT FOUND OR (SELECT count(*) FROM v2.g5_publish_quarantines q
      WHERE (q.scope_id,q.goal_id,q.evidence_digest)=(target_scope,target_goal,evidence))<>1 THEN
    RAISE EXCEPTION 'quarantine_not_found' USING ERRCODE='23514';
  END IF;
  SELECT r.* INTO prior FROM v2.g5_publish_quarantine_resolutions r
    WHERE (r.scope_id,r.goal_id,r.command_id)=(target_scope,target_goal,command_key);
  IF FOUND THEN
    IF (prior.evidence_digest,prior.disposition,prior.reason,prior.readback_digest,prior.receipt_digest)
        IS NOT DISTINCT FROM (evidence,decision,reason_text,readback,receipt)
        AND (decision='reject' OR (prior.task_id,prior.action_id)=(proof_task,proof_action))
        AND NOT (decision='adopt' AND EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
          WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest,r.disposition)=
            (target_scope,target_goal,quarantine.task_id,quarantine.action_id,evidence,'reject'))) THEN RETURN; END IF;
    RAISE EXCEPTION 'command_id_conflict' USING ERRCODE='23505';
  END IF;
  IF EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
      WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest)=
        (target_scope,target_goal,quarantine.task_id,quarantine.action_id,evidence)
      AND (decision=r.disposition OR r.disposition='reject' OR NOT v2.g5_quarantine_fenced(r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest))) THEN
    RAISE EXCEPTION 'quarantine_resolution_conflict' USING ERRCODE='23514';
  END IF;
  IF decision='adopt' AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_adoption_proofs p
      WHERE (p.scope_id,p.goal_id,p.task_id,p.action_id,p.evidence_digest,p.readback_digest,p.receipt_digest)=
        (target_scope,target_goal,proof_task,proof_action,evidence,readback,receipt)
        AND (p.task_id,p.action_id)=(quarantine.task_id,quarantine.action_id)) THEN
    RAISE EXCEPTION 'quarantine_adopt_unproven' USING ERRCODE='23514';
  END IF;
  INSERT INTO v2.g5_publish_quarantine_resolutions
    (scope_id,goal_id,task_id,action_id,evidence_digest,disposition,command_id,reason_digest,reason,
      readback_digest,receipt_digest,actor_id,principal_id,grant_id,grant_revision,grant_epoch)
    VALUES (target_scope,target_goal,quarantine.task_id,quarantine.action_id,evidence,decision,command_key,
      v2.g5_canonical_digest(to_jsonb(reason_text)),reason_text,readback,receipt,v2.setting('actor'),v2.setting('principal'),
      grant_key,grant_revision,grant_epoch);
END $$;
REVOKE ALL ON FUNCTION v2.resolve_g5_quarantine(text,v2.id,v2.digest,text,v2.id,text,v2.id,v2.id,v2.digest,v2.digest,v2.id,v2.counter,v2.counter) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.resolve_g5_quarantine(text,v2.id,v2.digest,text,v2.id,text,v2.id,v2.id,v2.digest,v2.digest,v2.id,v2.counter,v2.counter) TO v2_app;

CREATE POLICY g5_abandon_insert ON v2.g5_abandon_decisions FOR INSERT TO v2_owner
  WITH CHECK (session_user='g5_control' AND v2.owned(scope_id,'command'));
CREATE POLICY g5_abandon_inbox ON v2.inbox FOR SELECT TO v2_owner
  USING (session_user='g5_control' AND v2.owned(scope_id,'command')
    AND (actor_id,principal_id)=(v2.setting('actor'),v2.setting('principal')));
CREATE POLICY g5_abandon_outbox ON v2.outbox FOR SELECT TO v2_owner
  USING (session_user='g5_control' AND v2.owned(scope_id,'command'));

CREATE FUNCTION v2.record_g5_abandon(target_scope text,target_goal v2.id,command_key v2.id,
  reason_text text,reason_hash v2.digest,grant_key v2.id,grant_revision v2.counter,grant_epoch v2.counter)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
      AND v2.lock_g5_owner(target_scope,target_goal,grant_key,grant_revision,grant_epoch)
      AND reason_hash=v2.g5_canonical_digest(to_jsonb(reason_text))) IS NOT TRUE THEN
    RAISE EXCEPTION 'g5_abandon_denied' USING ERRCODE='42501';
  END IF;
  INSERT INTO v2.g5_abandon_decisions (scope_id,goal_id,command_id,reason_digest,reason)
    VALUES (target_scope,target_goal,command_key,reason_hash,reason_text);
END $$;
REVOKE ALL ON FUNCTION v2.record_g5_abandon(text,v2.id,v2.id,text,v2.digest,v2.id,v2.counter,v2.counter) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_g5_abandon(text,v2.id,v2.id,text,v2.digest,v2.id,v2.counter,v2.counter) TO v2_app;

-- The command writes the inbox and outbox after its lifecycle callback, in this same transaction.
CREATE FUNCTION v2.check_g5_abandon_command() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM v2.inbox i JOIN v2.outbox o USING (scope_id,goal_id,command_id,event_id)
      WHERE (i.scope_id,i.goal_id,i.command_id)=(NEW.scope_id,NEW.goal_id,NEW.command_id)
        AND i.body->>'kind'='goal_phase' AND o.workflow_control->>'kind'='abandon'
        AND o.workflow_control->'reason'=jsonb_build_object('evidenceId',NEW.command_id,'revision',1,'digest',NEW.reason_digest)
        AND i.body#>>'{reference,digest}'=v2.g5_canonical_digest(o.workflow_control)) THEN
    RAISE EXCEPTION 'g5_abandon_command_mismatch' USING ERRCODE='23514';
  END IF;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION v2.check_g5_abandon_command() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER g5_abandon_matches_command AFTER INSERT ON v2.g5_abandon_decisions
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION v2.check_g5_abandon_command();

CREATE POLICY g5_writer_dispatch_insert ON v2.g5_publish_dispatches FOR INSERT TO v2_owner
  WITH CHECK (v2.owned(scope_id,'dispatch') AND v2.setting('role')='service'
    AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution');
CREATE POLICY g5_publication_goal_read ON v2.goals FOR SELECT TO v2_owner USING (v2.owned(scope_id,'dispatch'));
GRANT EXECUTE ON FUNCTION v2.control_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text) TO v2_owner;
GRANT EXECUTE ON FUNCTION v2.brain_registry_canonical_json(jsonb) TO v2_owner;

CREATE FUNCTION v2.write_g5_publish_effect(target_scope text,target_goal v2.id,target_plan v2.id,target_task v2.id,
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
      AND v2.g5_canonical_digest(jsonb_build_object('repositoryId',publish_target->'repositoryId',
        'file',publish_write->'file','baseSha',publish_write->'baseSha','baseRef',publish_write->'baseRef',
        'headPrefix','refs/heads/g5/'))=approved_input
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
          AND task->>'baseRevision'=publish_write->>'baseSha'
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
REVOKE ALL ON FUNCTION v2.write_g5_publish_effect(text,v2.id,v2.id,v2.id,v2.id,v2.id,v2.id,v2.id,v2.digest,text,jsonb,jsonb,
  v2.id,text,v2.digest,v2.digest,v2.digest,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.write_g5_publish_effect(text,v2.id,v2.id,v2.id,v2.id,v2.id,v2.id,v2.id,v2.digest,text,jsonb,jsonb,
  v2.id,text,v2.digest,v2.digest,v2.digest,text,boolean) TO v2_app;

-- Evidence is authorized by the independent reader and bound to the locked claim.
-- A quarantine may precede the durable delivery, unlike a push or pull readback.
CREATE FUNCTION v2.append_g5_publish_evidence(evidence_kind text,record jsonb,target_plan v2.id,target_request v2.id,
  expected_request v2.digest,target_attempt v2.id,local_intent v2.digest,head_sha text,quarantine_evidence v2.digest DEFAULT NULL)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE claim v2.scheduler_claims;
DECLARE target_scope text := record->>'scope_id';
DECLARE target_goal v2.id := record->>'goal_id';
DECLARE target_task v2.id := record->>'task_id';
DECLARE target_action v2.id := record->>'action_id';
DECLARE delivery v2.delivery_attempts;
DECLARE latest v2.effect_receipts;
DECLARE candidate jsonb;
DECLARE matches boolean;
DECLARE inserted boolean;
BEGIN
  IF NOT v2.g5_control_reader(target_scope) THEN
    RAISE EXCEPTION 'g5_publish_reader_denied' USING ERRCODE='42501';
  END IF;
  claim := v2.lock_g5_publication(target_scope,target_goal,target_plan,target_task,target_request,target_attempt,false);
  IF claim.request_digest IS DISTINCT FROM expected_request OR claim.run_id IS NULL
      OR (record ? 'plan_id' AND (record->>'plan_id') IS DISTINCT FROM target_plan)
      OR (record ? 'run_id' AND (record->>'run_id') IS DISTINCT FROM claim.run_id)
      OR (record ? 'attempt_id' AND (record->>'attempt_id') IS DISTINCT FROM target_attempt)
      OR (record ? 'request_id' AND (record->>'request_id') IS DISTINCT FROM target_request)
      OR (record ? 'request_digest' AND (record->>'request_digest') IS DISTINCT FROM expected_request) THEN
    RAISE EXCEPTION 'receipt_scheduler_claim' USING ERRCODE='23514';
  END IF;

  SELECT d.* INTO delivery FROM v2.delivery_attempts d
    WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id,d.lease_id,d.lease_epoch)=
      (target_scope,target_goal,target_plan,target_task,claim.run_id,target_action,target_attempt,claim.lease_id,claim.lease_epoch)
      AND d.g5_publish_fenced AND d.body->>'kind'='g5_publish'
      AND d.body->>'intent'=local_intent AND (head_sha IS NULL OR d.body->>'sha'=head_sha)
    FOR UPDATE;
  IF delivery.attempt_id IS NULL AND (evidence_kind NOT IN ('absence','quarantine') OR EXISTS (
      SELECT 1 FROM v2.delivery_attempts d WHERE
        (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id)=(target_scope,target_goal,target_plan,target_task,claim.run_id))) THEN
    RAISE EXCEPTION 'delivery_receipt_binding' USING ERRCODE='23514';
  END IF;
  IF delivery.attempt_id IS NOT NULL THEN
    SELECT r.* INTO latest FROM v2.effect_receipts r WHERE
      (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
      (target_scope,target_goal,target_plan,target_task,claim.run_id,target_action,target_attempt)
    ORDER BY r.sequence DESC LIMIT 1;
  END IF;
  IF evidence_kind NOT IN ('absence','quarantine') AND NOT EXISTS (
    SELECT 1 FROM v2.g5_publish_dispatches m WHERE
      (m.scope_id,m.goal_id,m.plan_id,m.task_id,m.run_id,m.action_id,m.attempt_id)=
      (target_scope,target_goal,target_plan,target_task,claim.run_id,target_action,target_attempt)
      AND (NOT EXISTS (SELECT 1 FROM v2.g5_publish_effect_deliveries d WHERE
        (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)=
        (m.scope_id,m.goal_id,m.plan_id,m.task_id,m.run_id,m.action_id,m.attempt_id))
        OR EXISTS (SELECT 1 FROM v2.g5_publish_effect_dispatches d WHERE
          (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id,d.effect_kind)=
          (m.scope_id,m.goal_id,m.plan_id,m.task_id,m.run_id,m.action_id,m.attempt_id,
            CASE WHEN evidence_kind IN ('push','successor') THEN 'push' ELSE 'pull' END)))) THEN
    RAISE EXCEPTION 'publish_dispatch_binding' USING ERRCODE='23514';
  END IF;

  -- Once pull dispatch is durable, push readback cannot authorize a successor.
  IF evidence_kind='successor' AND EXISTS (SELECT 1 FROM v2.g5_publish_effect_dispatches m WHERE
    (m.scope_id,m.goal_id,m.plan_id,m.task_id,m.run_id,m.action_id,m.attempt_id,m.effect_kind)=
    (target_scope,target_goal,target_plan,target_task,claim.run_id,target_action,target_attempt,'pull')) THEN
    RAISE EXCEPTION 'publish_readback_conflict' USING ERRCODE='23514';
  END IF;

  -- A replay is bound to the same claim and delivery. It remains idempotent
  -- when a later stage has advanced the delivery. A new row must pass the
  -- stage checks below before it can commit.
  IF quarantine_evidence IS NULL THEN
    CASE evidence_kind
      WHEN 'absence' THEN
        candidate := record - 'action_id';
        INSERT INTO v2.g5_publish_absences SELECT (jsonb_populate_record(NULL::v2.g5_publish_absences,candidate)).*
          ON CONFLICT DO NOTHING;
        inserted := FOUND;
        SELECT EXISTS (SELECT 1 FROM v2.g5_publish_absences r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.request_id)=
            (candidate->>'scope_id',candidate->>'goal_id',candidate->>'plan_id',candidate->>'task_id',candidate->>'request_id') AND to_jsonb(r)=candidate) INTO matches;
      WHEN 'successor' THEN
        candidate := record;
        INSERT INTO v2.g5_publish_pull_successors SELECT (jsonb_populate_record(NULL::v2.g5_publish_pull_successors,candidate)).*
          ON CONFLICT DO NOTHING;
        inserted := FOUND;
        SELECT EXISTS (SELECT 1 FROM v2.g5_publish_pull_successors r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.request_id)=
            (candidate->>'scope_id',candidate->>'goal_id',candidate->>'plan_id',candidate->>'task_id',candidate->>'request_id') AND to_jsonb(r)=candidate) INTO matches;
      WHEN 'quarantine' THEN
        candidate := record;
        INSERT INTO v2.g5_publish_quarantines SELECT (jsonb_populate_record(NULL::v2.g5_publish_quarantines,candidate)).*
          ON CONFLICT DO NOTHING;
        inserted := FOUND;
        SELECT EXISTS (SELECT 1 FROM v2.g5_publish_quarantines r
          WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest)=
            (candidate->>'scope_id',candidate->>'goal_id',candidate->>'task_id',candidate->>'action_id',candidate->>'evidence_digest') AND to_jsonb(r)=candidate) INTO matches;
      WHEN 'adopted' THEN
        candidate := record;
        INSERT INTO v2.g5_publish_adopted_receipts SELECT (jsonb_populate_record(NULL::v2.g5_publish_adopted_receipts,candidate)).*
          ON CONFLICT DO NOTHING;
        inserted := FOUND;
        SELECT EXISTS (SELECT 1 FROM v2.g5_publish_adopted_receipts r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
            (candidate->>'scope_id',candidate->>'goal_id',candidate->>'plan_id',candidate->>'task_id',candidate->>'run_id',candidate->>'action_id',candidate->>'attempt_id') AND to_jsonb(r)=candidate) INTO matches;
      WHEN 'push' THEN
        candidate := record;
        INSERT INTO v2.g5_publish_push_readbacks SELECT (jsonb_populate_record(NULL::v2.g5_publish_push_readbacks,candidate)).*
          ON CONFLICT DO NOTHING;
        inserted := FOUND;
        SELECT EXISTS (SELECT 1 FROM v2.g5_publish_push_readbacks r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
            (candidate->>'scope_id',candidate->>'goal_id',candidate->>'plan_id',candidate->>'task_id',candidate->>'run_id',candidate->>'action_id',candidate->>'attempt_id') AND to_jsonb(r)=candidate) INTO matches;
      WHEN 'pull' THEN
        candidate := record;
        INSERT INTO v2.g5_publish_pull_readbacks SELECT (jsonb_populate_record(NULL::v2.g5_publish_pull_readbacks,candidate)).*
          ON CONFLICT DO NOTHING;
        inserted := FOUND;
        SELECT EXISTS (SELECT 1 FROM v2.g5_publish_pull_readbacks r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
            (candidate->>'scope_id',candidate->>'goal_id',candidate->>'plan_id',candidate->>'task_id',candidate->>'run_id',candidate->>'action_id',candidate->>'attempt_id') AND to_jsonb(r)=candidate) INTO matches;
      ELSE
        RAISE EXCEPTION 'g5_publish_evidence_kind' USING ERRCODE='23514';
    END CASE;
    IF matches IS NOT TRUE THEN RAISE EXCEPTION 'publish_readback_conflict' USING ERRCODE='23514'; END IF;
    IF NOT inserted THEN RETURN; END IF;
  END IF;

  IF evidence_kind IN ('absence','successor') AND NOT EXISTS (
    SELECT 1 FROM v2.leases l WHERE (l.scope_id,l.lease_id,l.epoch)=(target_scope,claim.lease_id,claim.lease_epoch)
      AND l.state='released') THEN RAISE EXCEPTION 'scheduler_stop_evidence_denied' USING ERRCODE='23514'; END IF;

  CASE evidence_kind
    WHEN 'absence' THEN
      IF claim.verified_stop_digest IS NULL OR record->>'local_intent' IS DISTINCT FROM local_intent
          OR latest.status IS NOT NULL AND latest.status NOT IN ('unknown','absent')
          OR EXISTS (SELECT 1 FROM v2.g5_publish_dispatches m WHERE
            (m.scope_id,m.goal_id,m.plan_id,m.task_id,m.run_id,m.action_id,m.attempt_id)=
            (target_scope,target_goal,target_plan,target_task,claim.run_id,target_action,target_attempt)) THEN
        RAISE EXCEPTION 'publish_absence_unproven' USING ERRCODE='23514';
      END IF;
    WHEN 'successor' THEN
      IF claim.verified_stop_digest IS NULL OR latest.status IS NOT NULL AND latest.status<>'unknown'
          OR NOT EXISTS (SELECT 1 FROM v2.g5_publish_push_readbacks p WHERE
            (p.scope_id,p.goal_id,p.plan_id,p.task_id,p.run_id,p.action_id,p.attempt_id,p.head_sha)=
            (target_scope,target_goal,target_plan,target_task,claim.run_id,target_action,target_attempt,
              append_g5_publish_evidence.head_sha)) THEN
        RAISE EXCEPTION 'publish_readback_conflict' USING ERRCODE='23514';
      END IF;
    WHEN 'push' THEN
      IF record->>'head_sha' IS DISTINCT FROM head_sha OR latest.status IS NOT NULL AND latest.status<>'unknown'
          OR EXISTS (SELECT 1 FROM v2.g5_publish_effect_dispatches m WHERE
            (m.scope_id,m.goal_id,m.plan_id,m.task_id,m.run_id,m.action_id,m.attempt_id,m.effect_kind)=
            (target_scope,target_goal,target_plan,target_task,claim.run_id,target_action,target_attempt,'pull')) THEN
        RAISE EXCEPTION 'publish_dispatch_binding' USING ERRCODE='23514';
      END IF;
    WHEN 'pull' THEN
      IF latest.status IS NOT NULL AND latest.status<>'unknown'
          AND (latest.status,latest.evidence_digest) IS DISTINCT FROM ('confirmed',record->>'receipt_digest')
          AND latest.status<>'quarantined' THEN
        RAISE EXCEPTION 'delivery_receipt_binding' USING ERRCODE='23514';
      END IF;
    WHEN 'adopted' THEN
      IF v2.g5_canonical_digest(record->'receipt') IS DISTINCT FROM record->>'receipt_digest'
          OR record#>>'{receipt,sha}' IS DISTINCT FROM head_sha
          OR NOT EXISTS (SELECT 1 FROM v2.g5_publish_pull_readbacks p WHERE
            (p.scope_id,p.goal_id,p.plan_id,p.task_id,p.run_id,p.action_id,p.attempt_id,p.receipt_digest)=
            (target_scope,target_goal,target_plan,target_task,claim.run_id,target_action,target_attempt,record->>'receipt_digest')) THEN
        RAISE EXCEPTION 'publish_readback_conflict' USING ERRCODE='23514';
      END IF;
    WHEN 'quarantine' THEN
      IF latest.status='absent' THEN RAISE EXCEPTION 'delivery_receipt_binding' USING ERRCODE='23514'; END IF;
    ELSE
      RAISE EXCEPTION 'g5_publish_evidence_kind' USING ERRCODE='23514';
  END CASE;

  IF evidence_kind='pull' AND latest.status='quarantined' AND quarantine_evidence IS NULL AND NOT EXISTS (
      SELECT 1 FROM v2.g5_publish_quarantine_resolutions r JOIN v2.g5_publish_adoption_proofs p
        USING (scope_id,goal_id,task_id,action_id,evidence_digest,receipt_digest,readback_digest)
      WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest,r.disposition,r.receipt_digest,r.readback_digest)=
        (target_scope,target_goal,target_task,target_action,latest.evidence_digest,'adopt',record->>'receipt_digest',record->>'readback_digest')
        AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions reject WHERE
          (reject.scope_id,reject.goal_id,reject.task_id,reject.action_id,reject.evidence_digest,reject.disposition)=
          (target_scope,target_goal,target_task,target_action,latest.evidence_digest,'reject'))) THEN
    RAISE EXCEPTION 'quarantine_adopt_unproven' USING ERRCODE='23514';
  END IF;

  IF quarantine_evidence IS NOT NULL THEN
    IF evidence_kind='pull' AND EXISTS (SELECT 1 FROM v2.g5_publish_adoption_proofs p WHERE
      (p.scope_id,p.goal_id,p.task_id,p.action_id,p.evidence_digest,p.receipt_digest,p.readback_digest)=
      (target_scope,target_goal,target_task,target_action,quarantine_evidence,record->>'receipt_digest',record->>'readback_digest')) THEN
      RETURN;
    END IF;
    IF evidence_kind<>'pull' OR (latest.status,latest.evidence_digest) IS DISTINCT FROM ('quarantined',quarantine_evidence)
        OR NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantines q WHERE
          (q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest)=
          (target_scope,target_goal,target_task,target_action,quarantine_evidence)) THEN
      RAISE EXCEPTION 'quarantine_adopt_unproven' USING ERRCODE='23514';
    END IF;
    INSERT INTO v2.g5_publish_adoption_proofs VALUES
      (target_scope,target_goal,target_task,target_action,quarantine_evidence,record->>'receipt_digest',record->>'readback_digest')
      ON CONFLICT DO NOTHING;
    IF EXISTS (SELECT 1 FROM v2.g5_publish_adoption_proofs p WHERE
      (p.scope_id,p.goal_id,p.task_id,p.action_id,p.evidence_digest,p.receipt_digest,p.readback_digest)=
      (target_scope,target_goal,target_task,target_action,quarantine_evidence,record->>'receipt_digest',record->>'readback_digest')) THEN RETURN; END IF;
    RAISE EXCEPTION 'publish_readback_conflict' USING ERRCODE='23514';
  END IF;


END $$;
REVOKE ALL ON FUNCTION v2.append_g5_publish_evidence(text,jsonb,v2.id,v2.id,v2.digest,v2.id,v2.digest,text,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.append_g5_publish_evidence(text,jsonb,v2.id,v2.id,v2.digest,v2.id,v2.digest,text,v2.digest) TO v2_app;

-- Legacy adoption decisions have no independently bound proof. Keep the fence
-- until the exact verified adoption is confirmed or the Owner rejects it.
CREATE FUNCTION v2.g5_quarantine_fenced(target_scope text,target_goal v2.id,target_task v2.id,target_action v2.id,
  evidence v2.digest) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
  SELECT NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
    WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest)=
      (target_scope,target_goal,target_task,target_action,evidence)
    AND (r.disposition='reject' OR EXISTS (SELECT 1 FROM v2.g5_publish_adoption_proofs p
      JOIN v2.effect_receipts w ON (w.scope_id,w.goal_id,w.task_id,w.action_id,w.status,w.evidence_digest)=
        (p.scope_id,p.goal_id,p.task_id,p.action_id,'quarantined',p.evidence_digest)
      JOIN v2.effect_receipts c ON (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.action_id,c.attempt_id)=
        (w.scope_id,w.goal_id,w.plan_id,w.task_id,w.run_id,w.action_id,w.attempt_id)
      WHERE (p.scope_id,p.goal_id,p.task_id,p.action_id,p.evidence_digest,p.receipt_digest,p.readback_digest)=
        (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest,r.receipt_digest,r.readback_digest)
        AND (c.status,c.evidence_digest)=('confirmed',r.receipt_digest) AND c.sequence>w.sequence)))
$$;
REVOKE ALL ON FUNCTION v2.g5_quarantine_fenced(text,v2.id,v2.id,v2.id,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.g5_quarantine_fenced(text,v2.id,v2.id,v2.id,v2.digest) TO v2_app;

CREATE OR REPLACE FUNCTION v2.reassign_stopped_claim(target_scope text, target_goal v2.id, target_plan v2.id, target_task v2.id,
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
      (claim.scope_id,claim.goal_id,claim.task_id) AND v2.g5_quarantine_fenced(q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest))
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
          AND (c.request_id=claim.request_id OR c.disposition='stopped_for_successor')
          AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_effect_dispatches m WHERE
            (m.scope_id,m.goal_id,m.plan_id,m.task_id,m.run_id,m.action_id,m.attempt_id,m.effect_kind)=
            (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id,'pull'))))) THEN RETURN NULL; END IF;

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

CREATE OR REPLACE FUNCTION v2.dispose_g5_terminal_claims(target_scope text, target_goal v2.id, terminal text)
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
      AND v2.g5_quarantine_fenced(q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest))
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
