-- TGP-P1b (#574, tgp1b-3c.md Q1): each critic slot is a claimed turn on the pinned Claude CLI route, dispatched by the
-- launcher supervisor (its own UID and DB role) through the same compare-and-set as the planner adapter.
-- * One private CAS body (0119's, unchanged: lock order, lease, fence for the start's own worker, reservation in the
--   open G3 window) takes the role and route the stored turn must have. Two entry points with separate privileges:
--   `dispatch_claimed_turn` (planner adapter: synthesis/api) and `dispatch_claimed_cli_turn` (supervisor:
--   challenger/claude_cli, the turn's own launcher pin). The worker and the adapter cannot call the CLI entry.
-- * The supervisor names a unique session ID; it is bound to (scope, turn, invocation, lease) in the transaction that
--   wins the CAS, before anything is spawned. A replay or a concurrent request finds the start dispatched: no session,
--   no spawn.
-- * Only the supervisor records a CLI turn's facts, each bound to that session: the receipt of the run it supervised
--   (no provider request ID), and the `session_ended` stop proof once that session ended. The verifier's generic stop
--   proof no longer accepts `session_ended`; reconciliation consumes such a proof only for the bound session.
-- * A critic slot reserves one call at 0 OpenRouter micros on the same route window (0117 `telegram_planning_reserve_micros`).

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = 'v2_planner_supervisor'
      AND NOT r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication)
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname <> 'v2_planner_supervisor'
      AND pg_has_role('v2_planner_supervisor', r.oid, 'MEMBER'))
    OR EXISTS (SELECT 1 FROM unnest(ARRAY['v2_owner', 'v2_policy', 'v2_app', 'v2_runtime_admin', 'v2_provision', 'v2_recovery',
      'v2_planner_adapter', 'v2_planner_verifier']) entry(role_name) WHERE pg_has_role(entry.role_name, 'v2_planner_supervisor', 'MEMBER'))
  THEN
    RAISE EXCEPTION 'telegram_planning_role_not_hardened' USING ERRCODE = '42501';
  END IF;
END
$$;

GRANT USAGE ON SCHEMA v2 TO v2_planner_supervisor;
GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE TABLE v2.telegram_planning_cli_sessions (
  scope_id text NOT NULL,
  turn_id v2.id NOT NULL,
  invocation_id v2.id NOT NULL,
  lease_id v2.id NOT NULL,
  -- The Claude CLI session ID (`claude --session-id`): one namespace for the whole launcher host, so unique globally.
  session_id v2.id NOT NULL UNIQUE CHECK (session_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
  bound_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  -- Set by the supervisor, committed before it spawns the child (tgp1b-step3-review F-05): NULL proves no launch.
  launched_at timestamptz,
  PRIMARY KEY (scope_id, turn_id),
  FOREIGN KEY (scope_id, turn_id) REFERENCES v2.telegram_planning_starts (scope_id, turn_id)
);
ALTER TABLE v2.telegram_planning_cli_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_cli_sessions FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.telegram_planning_cli_sessions FROM PUBLIC;
CREATE POLICY telegram_planning_cli_session_definer ON v2.telegram_planning_cli_sessions TO v2_policy
  USING (scope_id = v2.selected_scope()) WITH CHECK (scope_id = v2.selected_scope());
GRANT SELECT, INSERT, UPDATE (launched_at) ON v2.telegram_planning_cli_sessions TO v2_policy;

-- The session a `session_ended` proof names (NULL for the provider proofs and for proofs stored before this migration).
ALTER TABLE v2.telegram_planning_stop_proofs ADD COLUMN session_id v2.id;

-- 0119's compare-and-set body, parameterised by the role and route the stored turn must have. Private to the definer owner.
CREATE FUNCTION v2.claimed_dispatch_cas(target_turn text, lease_key text, want_role text, want_route text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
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
  IF NOT FOUND OR t.body->>'role' IS DISTINCT FROM want_role OR t.body#>>'{invocation,route}' IS DISTINCT FROM want_route THEN RETURN NULL; END IF;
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
ALTER FUNCTION v2.claimed_dispatch_cas(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.claimed_dispatch_cas(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_dispatch_cas(text,text,text,text) TO v2_policy;

-- The planner adapter's entry: an API synthesis turn only.
CREATE OR REPLACE FUNCTION v2.dispatch_claimed_turn(target_turn text, lease_key text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  RETURN v2.claimed_dispatch_cas(target_turn, lease_key, 'synthesis', 'api');
END $$;

-- The launcher supervisor's entry: a Claude CLI critic turn under its own launcher pin. The session is bound in the
-- winning transaction; every other caller gets NULL and binds nothing.
CREATE FUNCTION v2.dispatch_claimed_cli_turn(target_turn text, lease_key text, launcher text, session text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  won jsonb;
BEGIN
  IF NOT COALESCE(session ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$', false) THEN
    RAISE EXCEPTION 'telegram_planning_session_invalid' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn)
      AND x.tool_manifest_id::text = launcher) THEN
    RETURN NULL;
  END IF;
  won := v2.claimed_dispatch_cas(target_turn, lease_key, 'challenger', 'claude_cli');
  IF won IS NULL THEN RETURN NULL; END IF;
  INSERT INTO v2.telegram_planning_cli_sessions (scope_id, turn_id, invocation_id, lease_id, session_id)
    VALUES (s, target_turn, won#>>'{invocation,invocationId}', lease_key, session);
  RETURN won || jsonb_build_object('sessionId', session);
END $$;
ALTER FUNCTION v2.dispatch_claimed_cli_turn(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.dispatch_claimed_cli_turn(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.dispatch_claimed_cli_turn(text,text,text,text) TO v2_planner_supervisor;

-- The receipt of the run the supervisor itself supervised, bound to its session: the envelope digest of the observation
-- the worker will seal (settle compares it), a settlement with no provider request ID. Same convergence as 0117.
CREATE FUNCTION v2.record_telegram_planning_cli_receipt(target_turn text, session text, envelope text, settlement_body jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  inv jsonb;
  saved v2.telegram_planning_receipts;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' OR st.reconciliation IS NOT NULL
      OR (st.observation IS NOT NULL AND st.observation->>'digest' IS DISTINCT FROM envelope)
      OR NOT EXISTS (SELECT 1 FROM v2.telegram_planning_cli_sessions c
        WHERE (c.scope_id, c.turn_id, c.invocation_id, c.lease_id) = (s, target_turn, st.invocation_id, st.lease_id)
          AND c.session_id::text = session AND c.launched_at IS NOT NULL) THEN
    RETURN false;
  END IF;
  SELECT r.body INTO inv FROM v2.usage_reservations r WHERE (r.scope_id, r.invocation_id) = (s, st.invocation_id);
  -- F-02: the facts are this session's own: the Claude result names the bound session, and a success was served by the
  -- pinned requested model as the provider reported it.
  IF NOT COALESCE(settlement_body#>>'{raw,0,source}' = 'unavailable' OR (settlement_body#>>'{raw,0,source}' = 'claude_result'
        AND settlement_body#>>'{raw,0,eventId}' = session), false)
      OR (settlement_body->>'outcome' = 'succeeded' AND (settlement_body->'served' IS DISTINCT FROM inv->'requested'
        OR settlement_body->>'servedSource' IS DISTINCT FROM 'provider_reported')) THEN
    RAISE EXCEPTION 'telegram_planning_receipt_invalid' USING ERRCODE = '22023';
  END IF;
  IF NOT COALESCE(envelope ~ '^[0-9a-f]{64}$', false) OR jsonb_typeof(settlement_body) IS DISTINCT FROM 'object'
      OR settlement_body->'invocation' IS DISTINCT FROM inv OR inv->>'route' IS DISTINCT FROM 'claude_cli'
      OR settlement_body->>'recordId' IS DISTINCT FROM v2.g5_canonical_digest(jsonb_build_object('invocation', inv, 'kind', 'settlement'))
      OR settlement_body->>'kind' IS DISTINCT FROM 'settlement' OR settlement_body->>'outcome' NOT IN ('succeeded', 'failed')
      OR jsonb_typeof(settlement_body->'providerRequestId') IS DISTINCT FROM 'null' THEN
    RAISE EXCEPTION 'telegram_planning_receipt_invalid' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_receipts x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    IF saved.envelope_digest::text = envelope AND (saved.settlement - 'recordedAt') = (settlement_body - 'recordedAt') THEN RETURN true; END IF;
    RAISE EXCEPTION 'telegram_planning_receipt_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.telegram_planning_receipts (scope_id, turn_id, envelope_digest, settlement) VALUES (s, target_turn, envelope, settlement_body);
  RETURN true;
END $$;
ALTER FUNCTION v2.record_telegram_planning_cli_receipt(text,text,text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_cli_receipt(text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_cli_receipt(text,text,text,jsonb) TO v2_planner_supervisor;

-- The supervisor's confirmation that exactly the bound session ended. The same proof replays; another conflicts.
-- For a launched session it follows the child's exit; for a session with no committed launch it is the supervisor's
-- first-hand record that nothing ran, and it closes the launch window (the launch below refuses once a proof exists).
CREATE FUNCTION v2.record_telegram_planning_session_end(target_turn text, proof text, session text, evidence_ref jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  t v2.telegram_planning_turns;
  c v2.telegram_planning_cli_sessions;
  saved v2.telegram_planning_stop_proofs;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' THEN RETURN false; END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  SELECT * INTO c FROM v2.telegram_planning_cli_sessions x
    WHERE (x.scope_id, x.turn_id, x.invocation_id, x.lease_id) = (s, target_turn, st.invocation_id, st.lease_id) AND x.session_id::text = session;
  -- F-05: under the start lock, the end's kind matches the launch record: a never-launched end only for a session whose
  -- launch never committed (the launch can then no longer commit), an exit end only for a launched one.
  IF t.body#>>'{invocation,route}' IS DISTINCT FROM 'claude_cli' OR NOT v2.claimed_evidence_valid(evidence_ref)
      OR NOT COALESCE(proof ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$', false) OR c.session_id IS NULL
      OR (c.launched_at IS NULL) IS DISTINCT FROM (evidence_ref->>'digest'
        = v2.g5_canonical_digest(jsonb_build_array('tgp-session-never-launched-v1', session))) THEN
    RAISE EXCEPTION 'telegram_planning_stop_proof_invalid' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_stop_proofs x WHERE x.superseded_by IS NULL AND (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    IF (saved.proof_id::text, saved.session_id::text, saved.terminal_state, saved.evidence)
        IS NOT DISTINCT FROM (proof, session, 'session_ended', evidence_ref) THEN RETURN true; END IF;
    RAISE EXCEPTION 'telegram_planning_stop_proof_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.telegram_planning_stop_proofs (scope_id, proof_id, turn_id, invocation_id, lease_id, launcher_manifest_id,
      provider_request_id, terminal_state, evidence, session_id)
    VALUES (s, proof, target_turn, st.invocation_id, st.lease_id, t.tool_manifest_id, NULL, 'session_ended', evidence_ref, session);
  RETURN true;
END $$;
ALTER FUNCTION v2.record_telegram_planning_session_end(text,text,text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_session_end(text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_session_end(text,text,text,jsonb) TO v2_planner_supervisor;

-- F-05: the supervisor commits the launch of the bound session before it spawns the child. Refused when the lease has
-- ended, the start is reconciled, or a session end is already recorded: a spawn never follows a recorded end.
CREATE FUNCTION v2.record_telegram_planning_cli_launch(target_turn text, session text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  c v2.telegram_planning_cli_sessions;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' OR st.reconciliation IS NOT NULL OR st.lease_expires_at <= clock_timestamp() THEN
    RETURN false;
  END IF;
  SELECT * INTO c FROM v2.telegram_planning_cli_sessions x
    WHERE (x.scope_id, x.turn_id, x.invocation_id, x.lease_id) = (s, target_turn, st.invocation_id, st.lease_id) AND x.session_id::text = session;
  IF NOT FOUND OR c.launched_at IS NOT NULL OR EXISTS (SELECT 1 FROM v2.telegram_planning_stop_proofs p
      WHERE (p.scope_id, p.turn_id) = (s, target_turn) AND p.superseded_by IS NULL) THEN
    RETURN false;
  END IF;
  UPDATE v2.telegram_planning_cli_sessions SET launched_at = clock_timestamp() WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN true;
END $$;
ALTER FUNCTION v2.record_telegram_planning_cli_launch(text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_cli_launch(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_cli_launch(text,text) TO v2_planner_supervisor;

-- F-05: the supervisor's restart view of its scope: every bound session of an unresolved start without a recorded end,
-- with its stored turn and whether a launch was committed.
CREATE FUNCTION v2.open_claimed_cli_sessions() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE(jsonb_agg(jsonb_build_object('turn', t.body, 'leaseId', c.lease_id, 'sessionId', c.session_id,
      'launched', c.launched_at IS NOT NULL) ORDER BY c.turn_id), '[]'::jsonb)
  FROM v2.telegram_planning_cli_sessions c
  JOIN v2.telegram_planning_starts st ON (st.scope_id, st.turn_id, st.invocation_id, st.lease_id) = (c.scope_id, c.turn_id, c.invocation_id, c.lease_id)
  JOIN v2.telegram_planning_turns t ON (t.scope_id, t.turn_id) = (c.scope_id, c.turn_id)
  WHERE c.scope_id = v2.selected_scope() AND st.dispatch_state = 'dispatched' AND st.reconciliation IS NULL
    AND NOT EXISTS (SELECT 1 FROM v2.telegram_planning_stop_proofs p WHERE (p.scope_id, p.turn_id) = (c.scope_id, c.turn_id)
      AND p.superseded_by IS NULL)
$$;
ALTER FUNCTION v2.open_claimed_cli_sessions() OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.open_claimed_cli_sessions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.open_claimed_cli_sessions() TO v2_planner_supervisor;

-- 0123 stop proof: the verifier records provider proofs only; a CLI session end comes from the supervisor above.
CREATE OR REPLACE FUNCTION v2.record_telegram_planning_stop_proof(target_turn text, proof text, launcher text, provider_request text,
  terminal text, evidence_ref jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  t v2.telegram_planning_turns;
  saved v2.telegram_planning_stop_proofs;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' THEN RETURN false; END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF launcher IS DISTINCT FROM t.tool_manifest_id::text OR terminal IS DISTINCT FROM 'provider_terminal'
      OR t.body#>>'{invocation,route}' IS DISTINCT FROM 'api' OR NOT v2.claimed_evidence_valid(evidence_ref) THEN
    RAISE EXCEPTION 'telegram_planning_stop_proof_invalid' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r
      WHERE (r.scope_id, r.turn_id, r.invocation_id, r.lease_id) = (s, target_turn, st.invocation_id, st.lease_id)
        AND r.provider_request_id::text = provider_request) THEN
    RAISE EXCEPTION 'telegram_planning_stop_proof_invalid' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_stop_proofs x WHERE x.superseded_by IS NULL AND (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    IF (saved.proof_id::text, saved.launcher_manifest_id::text, saved.provider_request_id::text, saved.terminal_state, saved.evidence)
        IS NOT DISTINCT FROM (proof, launcher, provider_request, terminal, evidence_ref) THEN RETURN true; END IF;
    IF saved.terminal_state = terminal AND st.reconciliation IS NULL
        AND (saved.invocation_id, saved.lease_id, saved.provider_request_id::text)
          IS DISTINCT FROM (st.invocation_id, st.lease_id, provider_request) THEN
      UPDATE v2.telegram_planning_stop_proofs SET superseded_by = proof
        WHERE (scope_id, proof_id) = (s, saved.proof_id);
    ELSE
      RAISE EXCEPTION 'telegram_planning_stop_proof_conflict' USING ERRCODE = '23505';
    END IF;
  END IF;
  INSERT INTO v2.telegram_planning_stop_proofs (scope_id, proof_id, turn_id, invocation_id, lease_id, launcher_manifest_id,
      provider_request_id, terminal_state, evidence)
    VALUES (s, proof, target_turn, st.invocation_id, st.lease_id, launcher, provider_request, terminal, evidence_ref);
  RETURN true;
END $$;

-- 0121 reconciliation: an active (not superseded) proof only; `provider_terminal` needs the exact provider binding,
-- `session_ended` the exact bound session.
CREATE OR REPLACE FUNCTION v2.reconcile_claimed_start(target_turn text, proof text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  p v2.telegram_planning_stop_proofs;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND THEN RETURN 'unknown_turn'; END IF;
  IF st.observation IS NOT NULL THEN RETURN 'observed'; END IF;
  IF st.reconciliation IS NOT NULL THEN
    IF st.reconciliation->>'proofId' = proof THEN RETURN 'reconciled'; END IF;
    RAISE EXCEPTION 'telegram_planning_reconciliation_conflict' USING ERRCODE = '23505';
  END IF;
  IF st.dispatch_state = 'absent' THEN RETURN 'absent'; END IF;
  IF st.lease_expires_at > clock_timestamp() THEN RETURN 'in_progress'; END IF;
  IF st.dispatch_state = 'pending' THEN
    UPDATE v2.telegram_planning_starts SET dispatch_state = 'absent' WHERE (scope_id, turn_id) = (s, target_turn);
    RETURN 'absent';
  END IF;
  SELECT * INTO p FROM v2.telegram_planning_stop_proofs x WHERE (x.scope_id, x.proof_id) = (s, proof);
  IF NOT FOUND OR p.superseded_by IS NOT NULL
      OR (p.turn_id, p.invocation_id, p.lease_id) IS DISTINCT FROM (st.turn_id, st.invocation_id, st.lease_id)
      OR NOT v2.claimed_evidence_valid(p.evidence)
      OR (p.terminal_state = 'provider_terminal' AND NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r
        WHERE (r.scope_id, r.turn_id, r.invocation_id, r.lease_id) = (s, st.turn_id, st.invocation_id, st.lease_id)
          AND p.provider_request_id IS NOT NULL AND r.provider_request_id = p.provider_request_id))
      OR (p.terminal_state = 'session_ended' AND NOT EXISTS (SELECT 1 FROM v2.telegram_planning_cli_sessions c
        WHERE (c.scope_id, c.turn_id, c.invocation_id, c.lease_id) = (s, st.turn_id, st.invocation_id, st.lease_id)
          AND p.session_id IS NOT NULL AND c.session_id = p.session_id)) THEN
    RETURN 'unproven';
  END IF;
  UPDATE v2.telegram_planning_starts SET reconciliation = p.evidence || jsonb_build_object('proofId', p.proof_id)
    WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN 'reconciled';
END $$;

-- F-03: a provider request ID belongs to the stored API route only. The adapter's bind, the verifier's recovery and the
-- verifier's generic receipt refuse a CLI turn (its facts come from the supervisor, bound to its session).
CREATE OR REPLACE FUNCTION v2.record_telegram_planning_provider_request(target_turn text, lease_key text, provider_request text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  saved v2.telegram_planning_provider_requests;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' OR st.lease_id::text IS DISTINCT FROM lease_key OR st.reconciliation IS NOT NULL
      OR NOT EXISTS (SELECT 1 FROM v2.telegram_planning_turns t WHERE (t.scope_id, t.turn_id) = (s, target_turn)
        AND t.body#>>'{invocation,route}' = 'api') THEN
    RETURN false;
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_provider_requests x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    IF saved.provider_request_id::text = provider_request THEN RETURN true; END IF;
    RAISE EXCEPTION 'telegram_planning_provider_request_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.telegram_planning_provider_requests (scope_id, turn_id, invocation_id, lease_id, provider_request_id)
    VALUES (s, target_turn, st.invocation_id, st.lease_id, provider_request);
  RETURN true;
END $$;

CREATE OR REPLACE FUNCTION v2.recover_telegram_planning_provider_request(target_turn text, lease_key text, provider_request text,
  correlation jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  saved v2.telegram_planning_provider_requests;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' OR st.lease_id::text IS DISTINCT FROM lease_key OR st.reconciliation IS NOT NULL
      OR st.lease_expires_at > clock_timestamp()
      OR NOT EXISTS (SELECT 1 FROM v2.telegram_planning_turns t WHERE (t.scope_id, t.turn_id) = (s, target_turn)
        AND t.body#>>'{invocation,route}' = 'api') THEN
    RETURN false;
  END IF;
  IF NOT COALESCE(provider_request ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
      AND jsonb_typeof(correlation) = 'object'
      AND (SELECT count(*) FROM jsonb_object_keys(correlation)) = 4
      AND jsonb_typeof(correlation->'correlation') = 'string'
      AND correlation->>'correlation' = v2.claimed_dispatch_correlation(st.invocation_id, st.lease_id)
      AND correlation->'matches' = '1'::jsonb
      AND jsonb_typeof(correlation->'providerRequestId') = 'string' AND correlation->>'providerRequestId' = provider_request
      AND v2.claimed_evidence_valid(correlation->'evidence'), false) THEN
    RAISE EXCEPTION 'telegram_planning_correlation_invalid' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_provider_requests x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    IF saved.provider_request_id::text = provider_request THEN RETURN true; END IF;
    RAISE EXCEPTION 'telegram_planning_provider_request_conflict' USING ERRCODE = '23505';
  END IF;
  IF EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r WHERE r.scope_id = s AND r.provider_request_id::text = provider_request) THEN
    RETURN false;
  END IF;
  INSERT INTO v2.telegram_planning_provider_requests (scope_id, turn_id, invocation_id, lease_id, provider_request_id, recovery)
    VALUES (s, target_turn, st.invocation_id, st.lease_id, provider_request, correlation);
  RETURN true;
END $$;

CREATE OR REPLACE FUNCTION v2.record_telegram_planning_receipt(target_turn text, envelope text, settlement_body jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  inv jsonb;
  saved v2.telegram_planning_receipts;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' OR st.reconciliation IS NOT NULL OR st.observation IS NULL
      OR st.observation->>'digest' IS DISTINCT FROM envelope THEN
    RETURN false;
  END IF;
  SELECT r.body INTO inv FROM v2.usage_reservations r WHERE (r.scope_id, r.invocation_id) = (s, st.invocation_id);
  IF inv->>'route' IS DISTINCT FROM 'api' THEN RETURN false; END IF;
  IF jsonb_typeof(settlement_body) IS DISTINCT FROM 'object' OR settlement_body->'invocation' IS DISTINCT FROM inv
      OR settlement_body->>'recordId' IS DISTINCT FROM v2.g5_canonical_digest(jsonb_build_object('invocation', inv, 'kind', 'settlement'))
      OR settlement_body->>'kind' IS DISTINCT FROM 'settlement' OR settlement_body->>'outcome' NOT IN ('succeeded', 'failed') THEN
    RAISE EXCEPTION 'telegram_planning_receipt_invalid' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r
      WHERE (r.scope_id, r.turn_id, r.invocation_id, r.lease_id) = (s, target_turn, st.invocation_id, st.lease_id)
        AND (settlement_body->>'providerRequestId' IS NULL OR r.provider_request_id::text = settlement_body->>'providerRequestId')) THEN
    RETURN false;
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_receipts x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    IF saved.envelope_digest::text = envelope AND (saved.settlement - 'recordedAt') = (settlement_body - 'recordedAt') THEN RETURN true; END IF;
    RAISE EXCEPTION 'telegram_planning_receipt_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.telegram_planning_receipts (scope_id, turn_id, envelope_digest, settlement) VALUES (s, target_turn, envelope, settlement_body);
  RETURN true;
END $$;

-- F-04: a held start, by route. API: dispatched past its lease with no bound provider request (recovery by correlation).
-- Claude CLI: dispatched past its lease, never observed, with no recorded end of its bound session (the supervisor's
-- launch or exit is ambiguous; nothing releases the reservation). Each alert names its route.
CREATE FUNCTION v2.claimed_held_start(st v2.telegram_planning_starts, route text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT st.dispatch_state = 'dispatched' AND st.reconciliation IS NULL AND st.lease_expires_at <= clock_timestamp()
    AND CASE route
      WHEN 'api' THEN NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r WHERE (r.scope_id, r.turn_id) = (st.scope_id, st.turn_id))
      WHEN 'claude_cli' THEN st.observation IS NULL AND NOT EXISTS (SELECT 1 FROM v2.telegram_planning_stop_proofs p
        JOIN v2.telegram_planning_cli_sessions c ON (c.scope_id, c.turn_id, c.invocation_id, c.lease_id, c.session_id)
          = (p.scope_id, p.turn_id, p.invocation_id, p.lease_id, p.session_id)
        WHERE (p.scope_id, p.turn_id) = (st.scope_id, st.turn_id) AND p.superseded_by IS NULL AND p.terminal_state = 'session_ended')
      ELSE false END
$$;
ALTER FUNCTION v2.claimed_held_start(v2.telegram_planning_starts, text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.claimed_held_start(v2.telegram_planning_starts, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_held_start(v2.telegram_planning_starts, text) TO v2_policy;

CREATE OR REPLACE FUNCTION v2.raise_claimed_hold_alerts() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
BEGIN
  INSERT INTO v2.telegram_planning_hold_alerts (scope_id, turn_id, invocation_id, lease_id, account_id)
    SELECT st.scope_id, st.turn_id, st.invocation_id, st.lease_id, u.account_id FROM v2.telegram_planning_starts st
    JOIN v2.usage_reservations u ON (u.scope_id, u.invocation_id) = (st.scope_id, st.invocation_id)
    JOIN v2.telegram_planning_turns t ON (t.scope_id, t.turn_id) = (st.scope_id, st.turn_id)
    WHERE st.scope_id = s AND v2.claimed_held_start(st, t.body#>>'{invocation,route}')
    ORDER BY st.turn_id
  ON CONFLICT (scope_id, turn_id) DO NOTHING;
  RETURN COALESCE((SELECT jsonb_agg(jsonb_build_object('turnId', st.turn_id, 'invocationId', st.invocation_id, 'leaseId', st.lease_id,
      'route', t.body#>>'{invocation,route}', 'billingAccountId', h.account_id, 'microsHeld', g.micros,
      'startedAt', v2.iso_instant(st.started_at), 'raisedAt', v2.iso_instant(h.raised_at),
      'ageMs', floor(GREATEST(0, extract(epoch FROM (clock_timestamp() - st.started_at)) * 1000))::bigint) ORDER BY st.turn_id)
    FROM v2.telegram_planning_starts st
    JOIN v2.telegram_planning_turns t ON (t.scope_id, t.turn_id) = (st.scope_id, st.turn_id)
    JOIN v2.telegram_planning_hold_alerts h ON (h.scope_id, h.turn_id, h.lease_id) = (st.scope_id, st.turn_id, st.lease_id)
    JOIN v2.g3_reservations g ON (g.scope_id, g.invocation_id) = (st.scope_id, st.invocation_id)
    WHERE st.scope_id = s AND v2.claimed_held_start(st, t.body#>>'{invocation,route}')), '[]'::jsonb);
END $$;

CREATE OR REPLACE FUNCTION v2.pending_claimed_hold_alerts() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE((SELECT jsonb_agg(jsonb_build_object('turnId', st.turn_id, 'invocationId', st.invocation_id, 'leaseId', st.lease_id,
      'route', t.body#>>'{invocation,route}', 'billingAccountId', h.account_id, 'microsHeld', g.micros,
      'startedAt', v2.iso_instant(st.started_at), 'raisedAt', v2.iso_instant(h.raised_at),
      'ageMs', floor(GREATEST(0, extract(epoch FROM (clock_timestamp() - st.started_at)) * 1000))::bigint) ORDER BY st.turn_id)
    FROM v2.telegram_planning_starts st
    JOIN v2.telegram_planning_turns t ON (t.scope_id, t.turn_id) = (st.scope_id, st.turn_id)
    JOIN v2.telegram_planning_hold_alerts h ON (h.scope_id, h.turn_id, h.lease_id) = (st.scope_id, st.turn_id, st.lease_id)
    JOIN v2.g3_reservations g ON (g.scope_id, g.invocation_id) = (st.scope_id, st.invocation_id)
    WHERE h.scope_id = v2.selected_scope() AND h.acknowledged_at IS NULL), '[]'::jsonb)
$$;

-- F-04 / decision 3: the queue by route. API rows close from the provider readback and adjust from billing (unchanged).
-- A Claude CLI start past its lease, never observed, whose bound session has a recorded end, is closed with that proof.
CREATE OR REPLACE FUNCTION v2.claimed_reconcile_queue() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE(jsonb_agg(entry ORDER BY entry->>'step' DESC, entry->>'turnId'), '[]'::jsonb) FROM (
    SELECT jsonb_build_object('route', 'api', 'step', q.step, 'turnId', st.turn_id, 'invocationId', st.invocation_id,
        'leaseId', st.lease_id, 'providerRequestId', r.provider_request_id, 'launcherManifestId', t.tool_manifest_id,
        'startedAt', v2.iso_instant(st.started_at)) AS entry
    FROM v2.telegram_planning_starts st
    JOIN v2.telegram_planning_turns t ON (t.scope_id, t.turn_id) = (st.scope_id, st.turn_id)
    JOIN v2.telegram_planning_provider_requests r ON (r.scope_id, r.turn_id, r.invocation_id, r.lease_id)
      = (st.scope_id, st.turn_id, st.invocation_id, st.lease_id)
    CROSS JOIN LATERAL (SELECT CASE
        WHEN st.reconciliation IS NULL AND st.observation IS NULL AND st.dispatch_state = 'dispatched'
          AND st.lease_expires_at <= clock_timestamp() THEN 'stop'
        WHEN st.reconciliation IS NOT NULL AND EXISTS (SELECT 1 FROM v2.usage_ledger l
            WHERE (l.scope_id, l.invocation_id, l.kind) = (st.scope_id, st.invocation_id, 'settlement')
              AND l.body->>'outcome' = 'lost_response' AND l.body#>>'{cost,kind}' = 'unknown')
          THEN 'adjust' END AS step) q
    WHERE st.scope_id = v2.selected_scope() AND q.step IS NOT NULL AND t.body#>>'{invocation,route}' = 'api'
    UNION ALL
    SELECT jsonb_build_object('route', 'claude_cli', 'step', 'stop', 'turnId', st.turn_id, 'invocationId', st.invocation_id,
        'leaseId', st.lease_id, 'proofId', p.proof_id, 'sessionId', c.session_id, 'startedAt', v2.iso_instant(st.started_at))
    FROM v2.telegram_planning_starts st
    JOIN v2.telegram_planning_turns t ON (t.scope_id, t.turn_id) = (st.scope_id, st.turn_id)
    JOIN v2.telegram_planning_cli_sessions c ON (c.scope_id, c.turn_id, c.invocation_id, c.lease_id)
      = (st.scope_id, st.turn_id, st.invocation_id, st.lease_id)
    JOIN v2.telegram_planning_stop_proofs p ON (p.scope_id, p.turn_id, p.invocation_id, p.lease_id, p.session_id)
      = (c.scope_id, c.turn_id, c.invocation_id, c.lease_id, c.session_id) AND p.superseded_by IS NULL AND p.terminal_state = 'session_ended'
    WHERE st.scope_id = v2.selected_scope() AND t.body#>>'{invocation,route}' = 'claude_cli' AND st.reconciliation IS NULL
      AND st.observation IS NULL AND st.dispatch_state = 'dispatched' AND st.lease_expires_at <= clock_timestamp()) entries
$$;

-- F-06: the worker's observation, admitted under the start-row lock. When the supervisor already bound a receipt to this
-- start, an observation with another envelope digest is refused and not stored (the worker may retry the right bytes);
-- the same envelope is recorded as before. Lost-ACK and API paths are unchanged (no receipt precedes them).
CREATE OR REPLACE FUNCTION v2.record_telegram_planning_observation(target_turn text, envelope jsonb) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn)
    AND (x.actor_id::text, x.principal_id::text) = (v2.setting('actor'), v2.setting('principal')) FOR UPDATE;
  IF NOT FOUND THEN RETURN 'unknown_turn'; END IF;
  IF envelope IS NULL THEN
    IF st.dispatch_state = 'pending' AND st.observation IS NULL AND st.lease_expires_at <= clock_timestamp() THEN
      UPDATE v2.telegram_planning_starts SET dispatch_state = 'absent' WHERE (scope_id, turn_id) = (s, target_turn);
      RETURN 'absent';
    END IF;
    RETURN st.dispatch_state;
  END IF;
  IF jsonb_typeof(envelope) <> 'object' OR envelope->>'digest' !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'telegram_planning_observation_invalid' USING ERRCODE = '22023';
  END IF;
  IF st.observation IS NOT NULL THEN
    IF st.observation = envelope THEN RETURN 'recorded'; END IF;
    RAISE EXCEPTION 'telegram_planning_observation_conflict' USING ERRCODE = '23505';
  END IF;
  IF st.dispatch_state = 'absent' OR st.reconciliation IS NOT NULL THEN
    RAISE EXCEPTION 'telegram_planning_observation_conflict' USING ERRCODE = '23505';
  END IF;
  IF EXISTS (SELECT 1 FROM v2.telegram_planning_receipts r WHERE (r.scope_id, r.turn_id) = (s, target_turn)
      AND r.envelope_digest::text IS DISTINCT FROM envelope->>'digest') THEN
    RETURN 'mismatch';
  END IF;
  UPDATE v2.telegram_planning_starts SET observation = envelope WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN 'recorded';
END $$;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
