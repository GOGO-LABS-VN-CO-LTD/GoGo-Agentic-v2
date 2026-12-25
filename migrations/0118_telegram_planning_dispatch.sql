-- TGP-P1b commit 2 (#574, tgp1b-adapter.md): the planner dispatch moves behind the provider adapter, a separate process
-- under its own UID holding the provider key. Only the adapter's compare-and-set pending -> dispatched may send the one
-- provider POST; the worker can no longer dispatch (a replayed or duplicated IPC request finds the start dispatched and
-- sends nothing). The adapter runs as the provisioning identity in the interim (as the receipt writer and the
-- reconciler do); a dedicated adapter role with EXECUTE on this definer only is an Owner/infra item.

GRANT CREATE ON SCHEMA v2 TO v2_policy;

-- The dispatch fence takes the Goal head shared (a control writing the head waits, or wins first): lockable by the
-- definer owner, never updatable.
CREATE POLICY telegram_planning_goal_head_fence ON v2.goal_heads FOR UPDATE TO v2_policy
  USING (scope_id = v2.selected_scope()) WITH CHECK (false);
GRANT UPDATE (scope_id) ON v2.goal_heads TO v2_policy;
GRANT SELECT (bot_id) ON v2.telegram_intake_routes TO v2_policy;

-- The adapter's compare-and-set. Same lock order as the worker's claimed fence (recovery shared -> route/binding/pin
-- keys shared -> Goal head -> start row), the same checks the worker's dispatch made (live lease, no observation or
-- reconciliation, attempt fence live for the turn's own grant set, reservation in the open window), and the start row
-- bound to the attempt's worker. Returns the turn's invocation and the lease time left to exactly one caller; NULL to
-- every other (already dispatched, absent, expired, fenced).
CREATE FUNCTION v2.dispatch_claimed_turn(target_turn text, lease_key text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  t v2.telegram_planning_turns;
  a v2.telegram_planning_attempts;
  st v2.telegram_planning_starts;
  bot text;
  remaining double precision;
  saved text[];
  pol text;
  fence text;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN RETURN NULL; END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  -- The adapter dispatches the stored turn only: an API synthesis turn, whatever the worker's request said.
  IF NOT FOUND OR t.body->>'role' IS DISTINCT FROM 'synthesis' OR t.body#>>'{invocation,route}' IS DISTINCT FROM 'api' THEN RETURN NULL; END IF;
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, t.attempt_id);
  SELECT r.bot_id INTO bot FROM v2.telegram_intake_routes r WHERE r.route_id = a.route_id;
  IF a.attempt_id IS NULL OR bot IS NULL OR a.environment_id::text IS DISTINCT FROM v2.setting('environment') THEN RETURN NULL; END IF;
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
  -- The attempt fence is the worker's own (0115 live, 0116 fence): it reads the claim as the attempt's worker under the
  -- current deployment policy. Evaluated for exactly that worker, then the adapter's session settings are put back.
  saved := ARRAY[current_setting('v2.channel', true), current_setting('v2.role', true), current_setting('v2.actor', true),
    current_setting('v2.principal', true), current_setting('v2.policy', true)];
  SELECT d.policy_digest INTO pol FROM v2.deployment d WHERE d.singleton AND d.environment_id = a.environment_id;
  PERFORM set_config('v2.channel', 'worker', true), set_config('v2.role', 'service', true),
    set_config('v2.actor', a.worker_actor, true), set_config('v2.principal', a.worker_principal, true),
    set_config('v2.policy', coalesce(pol, ''), true);
  fence := v2.telegram_planning_fence(a, t.body#>>'{claim,grantSetDigest}');
  PERFORM set_config('v2.channel', coalesce(saved[1], ''), true), set_config('v2.role', coalesce(saved[2], ''), true),
    set_config('v2.actor', coalesce(saved[3], ''), true), set_config('v2.principal', coalesce(saved[4], ''), true),
    set_config('v2.policy', coalesce(saved[5], ''), true);
  IF fence <> 'live'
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
ALTER FUNCTION v2.dispatch_claimed_turn(text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.dispatch_claimed_turn(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.dispatch_claimed_turn(text,text) TO v2_provision;

-- The worker keeps only the plain lease check: its dispatch path is closed (one CAS owner, the adapter).
CREATE OR REPLACE FUNCTION v2.check_telegram_planning_start(target_turn text, target_set_digest text, lease_key text, dispatch boolean)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  t v2.telegram_planning_turns;
  a v2.telegram_planning_attempts;
BEGIN
  IF dispatch THEN RETURN false; END IF;
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id, x.lease_id) = (s, target_turn, lease_key)
    AND (x.actor_id::text, x.principal_id::text) = (v2.setting('actor'), v2.setting('principal'));
  IF NOT FOUND OR st.lease_expires_at <= clock_timestamp() OR st.observation IS NOT NULL OR st.dispatch_state = 'absent' THEN
    RETURN false;
  END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, t.attempt_id);
  RETURN v2.telegram_planning_fence(a, target_set_digest) = 'live'
    AND EXISTS (SELECT 1 FROM v2.reasoning_windows w JOIN v2.g3_reservations r USING (scope_id, window_id)
      WHERE (w.scope_id, w.window_id, r.invocation_id) = (s, t.window_id, t.invocation_id) AND w.lane = 'g3'
        AND clock_timestamp() >= w.starts_at AND clock_timestamp() < w.ends_at);
END $$;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
