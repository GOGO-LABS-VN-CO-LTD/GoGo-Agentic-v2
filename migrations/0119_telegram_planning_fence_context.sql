-- TGP-P1b (#574, tgp1b-3c.md Q3): the claimed attempt fence evaluated from explicit context. 0118's adapter CAS wrote
-- the worker's five session settings (channel, role, actor, principal, policy) around the fence, so every helper and RLS
-- policy evaluated inside the definer saw the worker's identity, and the restore turned a setting that never existed
-- into ''. The fence body moves into two private STABLE helpers that take scope, environment, worker and policy as
-- arguments and write no setting. The worker wrappers (`telegram_planning_live`, `telegram_planning_fence`) keep their
-- signatures and take the identity from the checked worker session; the adapter CAS takes the worker from the locked
-- start and attempt, the policy from the deployment row, and scope and environment from its authenticated context.

GRANT CREATE ON SCHEMA v2 TO v2_policy;

-- The create fence reads the attempt's create projection and any later control for the attempt's Goal. 0116 let the
-- definer owner read those rows only under the worker's session settings; this read path names no setting: the
-- selected scope, a Goal holding a claimed attempt, and only the rows the fence reads (the create step of an attempt;
-- outbox rows carrying a workflow control). Every reader is an existence check inside a v2_policy definer.
CREATE POLICY telegram_planning_fence_outbox_read ON v2.outbox FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope()
  AND workflow_control IS NOT NULL AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a
    WHERE (a.scope_id, a.goal_id) = (outbox.scope_id, outbox.goal_id)));
CREATE POLICY telegram_planning_fence_step_read ON v2.workflow_steps FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope()
  AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a
    WHERE (a.scope_id, a.goal_id, a.create_sequence) = (workflow_steps.scope_id, workflow_steps.goal_id, workflow_steps.sequence)));

-- Live authority of a claimed attempt for an explicit worker under an explicit deployment policy: the 0115 predicates,
-- in the same order, with every session read replaced by an argument. NULL context never matches.
CREATE FUNCTION v2.telegram_planning_live_state(scope_key text, env text, target_attempt text, target_plan text,
  target_grant text, target_set_digest text, ctx_actor text, ctx_principal text, ctx_policy text) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  a v2.telegram_planning_attempts;
  g record;
  latest record;
  state text;
BEGIN
  IF scope_key IS NULL OR env IS NULL OR ctx_actor IS NULL OR ctx_principal IS NULL OR ctx_policy IS NULL
      OR NOT EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton AND (d.environment_id, d.policy_digest) = (env, ctx_policy)) THEN
    RETURN 'unclaimable';
  END IF;
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id, x.environment_id) = (scope_key, target_attempt, env)
    AND (x.plan_id::text, x.grant_id::text) = (target_plan, target_grant)
    AND (x.worker_actor::text, x.worker_principal::text) = (ctx_actor, ctx_principal);
  IF NOT FOUND THEN RETURN 'unclaimable'; END IF;
  SELECT x.owner_actor, x.owner_id INTO g FROM v2.goals x WHERE (x.scope_id, x.goal_id) = (scope_key, a.goal_id);
  IF NOT EXISTS (SELECT 1 FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (scope_key, a.goal_id) AND h.plan_id IS NULL
      AND NOT h.workflow_fenced AND NOT h.workflow_terminal_pending AND h.scope_epoch = a.scope_epoch
      AND h.workflow_lineage = a.create_lineage AND ('goal-' || h.workflow_key) = a.logical_run_id) THEN
    RETURN 'unclaimable';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_intake_routes r WHERE r.route_id = a.route_id AND r.active AND (r.environment_id, r.scope_id) = (env, scope_key))
      OR NOT EXISTS (SELECT 1 FROM v2.telegram_bindings tb WHERE tb.binding_id = a.binding_id AND tb.active
        AND (tb.environment_id, tb.scope_id, tb.goal_id) = (env, scope_key, a.goal_id)) THEN
    RETURN 'unclaimable';
  END IF;
  SELECT m.revision, m.manifest_digest INTO latest FROM v2.telegram_planning_manifests m
    WHERE (m.environment_id, m.route_id, m.scope_id) = (env, a.route_id, scope_key) ORDER BY m.revision DESC LIMIT 1;
  IF NOT FOUND OR (latest.revision, latest.manifest_digest::text) IS DISTINCT FROM (a.manifest_revision, a.manifest_digest::text) THEN
    RETURN 'manifest_changed';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.g5_owner_key_pin k WHERE (k.environment_id, k.spki_digest) = (env, a.signer_digest)) THEN
    RETURN 'manifest_unpinned';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (scope_key, a.worker_actor, a.worker_principal)
        AND m.active AND m.role = 'service' AND m.epoch = a.membership_epoch
        AND m.privileges::text[] @> ARRAY['command','dispatch','read','export']
        AND m.purposes::text[] @> ARRAY['command','planning','reason','verify'])
      OR NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (scope_key, g.owner_actor, g.owner_id)
        AND m.active AND m.role = 'owner') THEN
    RETURN 'manifest_mismatch';
  END IF;
  state := v2.telegram_planning_grant_set_state(a);
  IF state = 'live' AND v2.g5_canonical_digest(v2.telegram_planning_grant_pins(a)) IS DISTINCT FROM target_set_digest THEN
    RETURN 'grant_set_mismatch';
  END IF;
  RETURN state;
END $$;
REVOKE ALL ON FUNCTION v2.telegram_planning_live_state(text,text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_live_state(text,text,text,text,text,text,text,text,text) TO v2_policy;

-- The create fence of a claimed attempt (0116) over live_state, for the same explicit context.
CREATE FUNCTION v2.telegram_planning_fence_state(scope_key text, env text, a v2.telegram_planning_attempts,
  target_set_digest text, ctx_actor text, ctx_principal text, ctx_policy text) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  state text;
BEGIN
  IF a.attempt_id IS NULL OR a.scope_id::text IS DISTINCT FROM scope_key THEN RETURN 'unclaimable'; END IF;
  state := v2.telegram_planning_live_state(scope_key, env, a.attempt_id, a.plan_id, a.grant_id, target_set_digest,
    ctx_actor, ctx_principal, ctx_policy);
  IF state IS DISTINCT FROM 'live' THEN RETURN coalesce(state, 'unclaimable'); END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (a.scope_id, a.goal_id)
      AND h.plan_id IS NULL AND NOT h.admission_open AND h.intake_digest IS NULL AND h.workflow_phase = 'intake'
      AND NOT h.workflow_fenced AND NOT h.workflow_terminal_pending AND h.workflow_resume_sequence IS NULL
      AND h.workflow_lineage = a.create_lineage AND h.workflow_sequence = a.create_sequence AND h.workflow_token = a.create_token
      AND h.scope_epoch = a.scope_epoch)
    OR NOT EXISTS (SELECT 1 FROM v2.goal_evidence_origins o WHERE (o.scope_id, o.goal_id, o.evidence_scope_id, o.brain_id, o.origin)
      = (a.scope_id, a.goal_id, a.scope_id, 'telegram-intake', 'direct'))
    OR NOT EXISTS (SELECT 1 FROM v2.outbox o JOIN v2.workflow_steps w USING (scope_id, goal_id, sequence)
      WHERE (o.scope_id, o.goal_id, o.sequence) = (a.scope_id, a.goal_id, a.create_sequence)
        AND o.workflow_control->>'kind' = 'create' AND w.token = a.create_token AND w.lineage = a.create_lineage)
    OR EXISTS (SELECT 1 FROM v2.outbox o WHERE (o.scope_id, o.goal_id) = (a.scope_id, a.goal_id) AND o.sequence > a.create_sequence
      AND o.workflow_control IS NOT NULL) THEN
    RETURN 'create_fence_moved';
  END IF;
  RETURN 'live';
END $$;
REVOKE ALL ON FUNCTION v2.telegram_planning_fence_state(text,text,v2.telegram_planning_attempts,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_fence_state(text,text,v2.telegram_planning_attempts,text,text,text,text) TO v2_policy;

-- The worker wrappers: the identity of the checked worker session, the same answers as before.
CREATE OR REPLACE FUNCTION v2.telegram_planning_live(target_attempt text, target_plan text, target_grant text, target_set_digest text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF v2.setting('channel') IS DISTINCT FROM 'worker' OR v2.setting('role') IS DISTINCT FROM 'service' THEN RETURN 'unclaimable'; END IF;
  RETURN v2.telegram_planning_live_state(v2.selected_scope(), v2.setting('environment'), target_attempt, target_plan, target_grant,
    target_set_digest, v2.setting('actor'), v2.setting('principal'), v2.setting('policy'));
END $$;

CREATE OR REPLACE FUNCTION v2.telegram_planning_fence(a v2.telegram_planning_attempts, target_set_digest text) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF v2.setting('channel') IS DISTINCT FROM 'worker' OR v2.setting('role') IS DISTINCT FROM 'service' THEN RETURN 'unclaimable'; END IF;
  RETURN v2.telegram_planning_fence_state(v2.selected_scope(), v2.setting('environment'), a, target_set_digest,
    v2.setting('actor'), v2.setting('principal'), v2.setting('policy'));
END $$;

-- The adapter's compare-and-set (0118), the fence read from explicit context: no session setting is written. The CAS
-- goes on only when the fence answers exactly 'live' (a NULL answer refuses).
CREATE OR REPLACE FUNCTION v2.dispatch_claimed_turn(target_turn text, lease_key text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  env text := v2.setting('environment');
  t v2.telegram_planning_turns;
  a v2.telegram_planning_attempts;
  st v2.telegram_planning_starts;
  bot text;
  remaining double precision;
  pol text;
  fence text;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN RETURN NULL; END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  -- The adapter dispatches the stored turn only: an API synthesis turn, whatever the worker's request said.
  IF NOT FOUND OR t.body->>'role' IS DISTINCT FROM 'synthesis' OR t.body#>>'{invocation,route}' IS DISTINCT FROM 'api' THEN RETURN NULL; END IF;
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, t.attempt_id);
  SELECT r.bot_id INTO bot FROM v2.telegram_intake_routes r WHERE r.route_id = a.route_id;
  IF a.attempt_id IS NULL OR bot IS NULL OR a.environment_id::text IS DISTINCT FROM env THEN RETURN NULL; END IF;
  PERFORM pg_advisory_xact_lock_shared(171, 2);
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-manifest:' || a.environment_id || ':' || a.route_id, 0));
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-intake-binding:' || bot, 0));
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-pin:' || a.environment_id, 0));
  PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (s, a.goal_id) FOR SHARE;
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id, x.lease_id) = (s, target_turn, lease_key) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'pending' OR st.lease_expires_at <= clock_timestamp() OR st.observation IS NOT NULL
      OR st.reconciliation IS NOT NULL
      OR (st.actor_id::text, st.principal_id::text) IS DISTINCT FROM (a.worker_actor::text, a.worker_principal::text) THEN
    RETURN NULL;
  END IF;
  -- The attempt fence for exactly the start's worker (locked start = attempt worker), under the deployment's policy.
  SELECT d.policy_digest INTO pol FROM v2.deployment d WHERE d.singleton AND d.environment_id = a.environment_id;
  fence := v2.telegram_planning_fence_state(s, env, a, t.body#>>'{claim,grantSetDigest}', st.actor_id, st.principal_id, pol);
  IF fence IS DISTINCT FROM 'live'
      OR NOT EXISTS (SELECT 1 FROM v2.reasoning_windows w JOIN v2.g3_reservations r USING (scope_id, window_id)
        WHERE (w.scope_id, w.window_id, r.invocation_id) = (s, t.window_id, t.invocation_id) AND w.lane = 'g3'
          AND clock_timestamp() >= w.starts_at AND clock_timestamp() < w.ends_at) THEN
    RETURN NULL;
  END IF;
  UPDATE v2.telegram_planning_starts SET dispatch_state = 'dispatched' WHERE (scope_id, turn_id) = (s, target_turn);
  remaining := GREATEST(0, extract(epoch FROM (st.lease_expires_at - clock_timestamp())) * 1000);
  RETURN jsonb_build_object('turnId', t.turn_id, 'invocation', t.body->'invocation', 'leaseId', st.lease_id,
    'remainingMs', floor(remaining));
END $$;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
