-- TGP-P1b budget (#574, tgp1b-budget.md): the claimed turn reserves and settles through `v2_policy` definers, so the
-- commissioned worker keeps its signed profile [command, dispatch, read, export] without `finance`. One G3 window per
-- signed route is shared by every Goal on it; the trusted installer binds it. Only a trusted reconciler (the provisioning
-- identity, as the snapshot writer) closes a dispatched start, and only with a stored terminal proof. `reserve_g3`, the
-- `g5-pilot` alias and the 0070 renewal logic are unchanged.

-- The definers below are owned by v2_policy; it holds CREATE only while this migration runs.
GRANT CREATE ON SCHEMA v2 TO v2_policy;

-- 1. One window per signed route. Written only by the installer's definer; a window owned by a pilot or a per-Goal
-- binding, or holding bookings of unknown owner, is refused. Both sides take the same window-owner lock.
CREATE TABLE v2.telegram_planning_route_windows (
  scope_id text NOT NULL,
  window_id v2.id NOT NULL,
  environment_id v2.id NOT NULL,
  route_id v2.id NOT NULL REFERENCES v2.telegram_intake_routes,
  account_id v2.id NOT NULL,
  cost_center_id v2.id NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, window_id),
  FOREIGN KEY (scope_id, window_id) REFERENCES v2.reasoning_windows
);
ALTER TABLE v2.telegram_planning_route_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_route_windows FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.telegram_planning_route_windows FROM PUBLIC;
CREATE POLICY telegram_planning_route_window_definer ON v2.telegram_planning_route_windows FOR SELECT TO v2_policy USING (true);
CREATE POLICY telegram_planning_route_window_bind ON v2.telegram_planning_route_windows FOR INSERT TO v2_policy WITH CHECK (true);
GRANT SELECT, INSERT ON v2.telegram_planning_route_windows TO v2_policy;

CREATE FUNCTION v2.lock_g3_window_owner(scope_key text, window_key text) RETURNS void
LANGUAGE sql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT pg_advisory_xact_lock(hashtextextended(scope_key || '/' || window_key, 38003))
$$;
REVOKE ALL ON FUNCTION v2.lock_g3_window_owner(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_g3_window_owner(text,text) TO v2_policy;

CREATE POLICY telegram_planning_owner_bindings ON v2.budget_window_bindings FOR SELECT TO v2_policy USING (true);
CREATE POLICY telegram_planning_owner_pilots ON v2.pilot_window_owners FOR SELECT TO v2_policy USING (true);
GRANT SELECT (scope_id, window_id) ON v2.budget_window_bindings, v2.pilot_window_owners TO v2_policy;

-- The installer binds the window its signed manifest revision names, under the selected Product and environment: the
-- scope, window, billing account and cost center all come from the stored signed body, never from arguments.
CREATE FUNCTION v2.bind_telegram_planning_window(route text, manifest_revision bigint) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  m v2.telegram_planning_manifests;
  budget jsonb;
  saved v2.telegram_planning_route_windows;
  planner_ceiling integer;
  provisioned bigint;
BEGIN
  SELECT * INTO m FROM v2.telegram_planning_manifests x
    WHERE (x.environment_id, x.route_id, x.revision) = (v2.setting('environment'), route, manifest_revision);
  budget := m.body#>'{claims,budget}';
  IF NOT FOUND OR m.scope_id IS DISTINCT FROM v2.selected_scope() OR budget->>'windowId' IS NULL
      OR budget->>'billingAccountId' IS NULL OR budget->>'costCenterId' IS NULL THEN
    RETURN false;
  END IF;
  PERFORM v2.lock_g3_window_owner(m.scope_id, budget->>'windowId');
  -- tgp1b-cap.md §1: the signed cap is the route window's total. Both it and the provisioned window cap must hold at
  -- least one full planner ceiling (priced for the signed planner model), checked before an existing binding returns.
  planner_ceiling := v2.telegram_planning_reserve_micros(jsonb_build_object('route', 'api', 'requested', m.body#>'{claims,models,planner}'));
  SELECT w.openrouter_cap_micros::bigint INTO provisioned FROM v2.reasoning_windows w
    WHERE (w.scope_id, w.window_id, w.lane) = (m.scope_id, budget->>'windowId', 'g3');
  IF NOT FOUND OR planner_ceiling IS NULL OR planner_ceiling <= 0 OR (budget->>'capMicros') IS NULL
      OR LEAST(provisioned, (budget->>'capMicros')::bigint) < planner_ceiling THEN
    RETURN false;
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_route_windows b WHERE (b.scope_id, b.window_id) = (m.scope_id, budget->>'windowId');
  IF FOUND THEN
    RETURN (saved.environment_id::text, saved.route_id::text, saved.account_id::text, saved.cost_center_id::text)
      = (m.environment_id::text, m.route_id::text, budget->>'billingAccountId', budget->>'costCenterId');
  END IF;
  IF EXISTS (SELECT 1 FROM v2.budget_window_bindings b WHERE (b.scope_id, b.window_id) = (m.scope_id, budget->>'windowId'))
      OR EXISTS (SELECT 1 FROM v2.pilot_window_owners p WHERE (p.scope_id, p.window_id) = (m.scope_id, budget->>'windowId'))
      OR EXISTS (SELECT 1 FROM v2.g3_reservations r WHERE (r.scope_id, r.window_id) = (m.scope_id, budget->>'windowId')) THEN
    RETURN false;
  END IF;
  INSERT INTO v2.telegram_planning_route_windows (scope_id, window_id, environment_id, route_id, account_id, cost_center_id)
    VALUES (m.scope_id, budget->>'windowId', m.environment_id, m.route_id, budget->>'billingAccountId', budget->>'costCenterId');
  RETURN true;
END $$;
ALTER FUNCTION v2.bind_telegram_planning_window(text,bigint) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.bind_telegram_planning_window(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.bind_telegram_planning_window(text,bigint) TO v2_provision;

-- A pilot owner or a per-Goal binding never takes a route's window.
CREATE FUNCTION v2.refuse_route_window_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM v2.lock_g3_window_owner(NEW.scope_id, NEW.window_id);
  IF EXISTS (SELECT 1 FROM v2.telegram_planning_route_windows b WHERE (b.scope_id, b.window_id) = (NEW.scope_id, NEW.window_id)) THEN
    RAISE EXCEPTION 'g3_window_owned_by_route' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
ALTER FUNCTION v2.refuse_route_window_owner() OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.refuse_route_window_owner() FROM PUBLIC;
CREATE TRIGGER refuse_route_window_owner BEFORE INSERT ON v2.budget_window_bindings
  FOR EACH ROW EXECUTE FUNCTION v2.refuse_route_window_owner();
CREATE TRIGGER refuse_route_window_owner BEFORE INSERT ON v2.pilot_window_owners
  FOR EACH ROW EXECUTE FUNCTION v2.refuse_route_window_owner();

-- 2. The model's reservation ceiling, as src/reasoning/routes.ts `reasoningApiReserveMicros` prices the pinned planner
-- (test/persistence/telegram-planning-turns.test.ts pins the two equal). The CLI critic books a call at 0 micros.
CREATE FUNCTION v2.telegram_planning_reserve_micros(invocation jsonb) RETURNS integer
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT CASE
    WHEN invocation->>'route' = 'api' AND invocation#>>'{requested,provider}' = 'openrouter'
      AND invocation#>>'{requested,model}' = 'openai/gpt-6.2-astra' AND invocation#>>'{requested,family}' = 'gpt' THEN 425984
    WHEN invocation->>'route' = 'claude_cli' AND invocation#>>'{requested,provider}' = 'claude' THEN 0
  END
$$;
REVOKE ALL ON FUNCTION v2.telegram_planning_reserve_micros(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_reserve_micros(jsonb) TO v2_policy;

-- The reservation's writes, all as the definer owner under the selected scope.
CREATE POLICY telegram_planning_window_debit ON v2.reasoning_windows FOR UPDATE TO v2_policy
  USING (scope_id = v2.selected_scope()) WITH CHECK (scope_id = v2.selected_scope());
GRANT UPDATE (calls, reserved_micros) ON v2.reasoning_windows TO v2_policy;
CREATE POLICY telegram_planning_usage_reserve ON v2.usage_reservations FOR INSERT TO v2_policy
  WITH CHECK (scope_id = v2.selected_scope() AND plan_id IS NULL AND task_id IS NULL AND run_id IS NULL);
GRANT SELECT, INSERT ON v2.usage_reservations TO v2_policy;
CREATE POLICY telegram_planning_usage_append ON v2.usage_ledger FOR INSERT TO v2_policy
  WITH CHECK (scope_id = v2.selected_scope() AND kind IN ('reservation', 'settlement'));
GRANT INSERT ON v2.usage_ledger TO v2_policy;
CREATE POLICY telegram_planning_booking ON v2.g3_reservations FOR INSERT TO v2_policy WITH CHECK (scope_id = v2.selected_scope());
GRANT INSERT ON v2.g3_reservations TO v2_policy;
CREATE POLICY telegram_planning_accounts ON v2.budget_accounts FOR SELECT TO v2_policy USING (true);
GRANT SELECT ON v2.budget_accounts TO v2_policy;
GRANT EXECUTE ON FUNCTION v2.lock_budget(text,text,text), v2.g3_budget_usage(text,text,text) TO v2_policy;
-- The start reads its own allow decision (policy gate, same transaction).
CREATE POLICY telegram_planning_start_allow ON v2.policy_decisions FOR SELECT TO v2_policy
  USING (scope_id = v2.selected_scope() AND outcome = 'allow' AND binding_kind = 'attempt' AND operation = 'effect.preplan_read'
    AND actor_id = v2.setting('actor') AND principal_id = v2.setting('principal'));
GRANT SELECT (attempt_id, lease_id, lease_epoch) ON v2.policy_decisions TO v2_policy;

-- The ISO-8601 UTC instant TypeScript writes (`Date.prototype.toISOString`).
CREATE FUNCTION v2.iso_instant(instant timestamptz) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT to_char(instant AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
$$;
REVOKE ALL ON FUNCTION v2.iso_instant(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.iso_instant(timestamptz) TO v2_policy;

-- Private: called only from the start below, after authorization and before the start row, in its transaction. Every
-- value is derived from the prepared turn, the attempt's exact signed manifest, its route window and the price rule.
-- Lock order after the start's own: lock_budget(account, scope, goal), then the window row.
CREATE FUNCTION v2.reserve_claimed_turn(target_turn text, target_digest text, set_digest text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  t v2.telegram_planning_turns;
  a v2.telegram_planning_attempts;
  budget jsonb;
  inv jsonb;
  ceiling integer;
  account v2.budget_accounts;
  meter record;
  record_body jsonb;
  debited integer;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN RETURN false; END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id, x.turn_digest) = (s, target_turn, target_digest);
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, t.attempt_id);
  IF (a.worker_actor::text, a.worker_principal::text) IS DISTINCT FROM (v2.setting('actor'), v2.setting('principal'))
      OR v2.telegram_planning_fence(a, set_digest) <> 'live' THEN
    RETURN false;
  END IF;
  SELECT m.body#>'{claims,budget}' INTO budget FROM v2.telegram_planning_manifests m
    WHERE (m.environment_id, m.route_id, m.revision, m.manifest_digest) = (a.environment_id, a.route_id, a.manifest_revision, a.manifest_digest);
  inv := t.body->'invocation';
  IF budget IS NULL OR budget->>'windowId' IS DISTINCT FROM t.window_id::text
      OR inv->>'invocationId' IS DISTINCT FROM t.invocation_id::text OR inv#>>'{work,goalId}' IS DISTINCT FROM a.goal_id::text
      OR inv->>'billingAccountId' IS DISTINCT FROM budget->>'billingAccountId'
      OR inv->>'costCenterId' IS DISTINCT FROM budget->>'costCenterId'
      OR NOT EXISTS (SELECT 1 FROM v2.telegram_planning_route_windows b WHERE (b.scope_id, b.window_id) = (s, t.window_id)
        AND (b.environment_id, b.route_id, b.account_id::text, b.cost_center_id::text)
          = (a.environment_id, a.route_id, budget->>'billingAccountId', budget->>'costCenterId')) THEN
    RETURN false;
  END IF;
  ceiling := v2.telegram_planning_reserve_micros(inv);
  IF ceiling IS NULL OR ceiling < 0 THEN RETURN false; END IF;
  PERFORM v2.lock_budget(budget->>'billingAccountId', s, a.goal_id);
  IF EXISTS (SELECT 1 FROM v2.g3_reservations r WHERE (r.scope_id, r.invocation_id) = (s, t.invocation_id))
      OR EXISTS (SELECT 1 FROM v2.usage_reservations u WHERE (u.scope_id, u.invocation_id) = (s, t.invocation_id)) THEN
    RETURN false;
  END IF;
  SELECT * INTO account FROM v2.budget_accounts x WHERE x.account_id = budget->>'billingAccountId';
  IF FOUND THEN
    SELECT * INTO meter FROM v2.g3_budget_usage(account.account_id, s, a.goal_id);
    IF meter.account_calls >= account.max_calls OR meter.account_micros + ceiling > account.cap_micros THEN RETURN false; END IF;
  END IF;
  -- One conditional debit: two Goals racing for the last call or micros serialize on this row.
  WITH debit AS (UPDATE v2.reasoning_windows w SET calls = w.calls + 1, reserved_micros = w.reserved_micros + ceiling
    WHERE (w.scope_id, w.window_id, w.lane) = (s, t.window_id, 'g3')
      AND clock_timestamp() >= w.starts_at AND clock_timestamp() < w.ends_at AND w.calls < w.max_calls
      AND w.reserved_micros + ceiling <= LEAST(w.openrouter_cap_micros::bigint, (budget->>'capMicros')::bigint)
    RETURNING 1)
  SELECT count(*) INTO debited FROM debit;
  IF debited <> 1 THEN RETURN false; END IF;
  INSERT INTO v2.usage_reservations (scope_id, invocation_id, account_id, brain_id, goal_id, plan_id, task_id, run_id, body)
    VALUES (s, t.invocation_id, budget->>'billingAccountId', inv->>'brainId', a.goal_id, NULL, NULL, NULL, inv);
  record_body := jsonb_build_object('version', 1, 'kind', 'reservation', 'invocation', inv,
    'recordId', v2.g5_canonical_digest(jsonb_build_object('invocation', inv, 'kind', 'reservation')),
    'recordedAt', v2.iso_instant(clock_timestamp()));
  INSERT INTO v2.usage_ledger (scope_id, invocation_id, account_id, record_id, kind, provider_request_id, goal_id, plan_id, task_id,
      adjusts_id, body)
    VALUES (s, t.invocation_id, budget->>'billingAccountId', record_body->>'recordId', 'reservation', NULL, NULL, NULL, NULL, NULL, record_body);
  INSERT INTO v2.g3_reservations (scope_id, invocation_id, window_id, micros) VALUES (s, t.invocation_id, t.window_id, ceiling);
  RETURN true;
END $$;
ALTER FUNCTION v2.reserve_claimed_turn(text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.reserve_claimed_turn(text,text,text) FROM PUBLIC;

-- The claimed start entry point: the turn and a bounded lease duration only. The lease ID and expiry, the reservation
-- and the start row commit together; the policy gate's allow for exactly this lease must already be in the transaction.
DROP FUNCTION v2.start_telegram_planning_turn(text,text,text,integer,timestamptz);
CREATE FUNCTION v2.start_claimed_turn(target_turn text, target_digest text, set_digest text, lease_ms integer) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  t v2.telegram_planning_turns;
  a v2.telegram_planning_attempts;
  lease_key text;
  grant_end timestamptz;
  window_end timestamptz;
  granted timestamptz;
  expires timestamptz;
BEGIN
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id, x.turn_digest) = (s, target_turn, target_digest);
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, t.attempt_id);
  IF (a.worker_actor::text, a.worker_principal::text) IS DISTINCT FROM (v2.setting('actor'), v2.setting('principal'))
      OR v2.setting('channel') IS DISTINCT FROM 'worker' OR v2.setting('role') IS DISTINCT FROM 'service'
      OR v2.setting('purpose') IS DISTINCT FROM 'reason' OR NOT v2.owned(s, 'dispatch')
      OR lease_ms NOT BETWEEN 1 AND 600000 THEN
    RETURN NULL;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('["telegram_planning_starts",' || to_json(s)::text || ','
    || to_json(target_turn)::text || ']', 0));
  IF EXISTS (SELECT 1 FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn)) THEN RETURN NULL; END IF;
  IF v2.telegram_planning_fence(a, set_digest) <> 'live' THEN RETURN NULL; END IF;
  lease_key := 'tgp-lease-' || v2.g5_canonical_digest(jsonb_build_array('tgp-lease-v1', t.invocation_id::text, target_digest));
  IF NOT EXISTS (SELECT 1 FROM v2.policy_decisions d WHERE d.scope_id = s AND d.outcome = 'allow' AND d.binding_kind = 'attempt'
      AND d.operation = 'effect.preplan_read' AND (d.attempt_id, d.lease_id, d.lease_epoch) = (t.invocation_id, lease_key, 1)
      AND (d.actor_id::text, d.principal_id::text) = (v2.setting('actor'), v2.setting('principal'))) THEN
    RETURN NULL;
  END IF;
  SELECT g.expires_at INTO grant_end FROM v2.telegram_planning_attempt_grants g WHERE (g.scope_id, g.attempt_id, g.binding)
    = (s, t.attempt_id, CASE t.role WHEN 'synthesis' THEN 'caller_preplan_synthesis' ELSE 'caller_preplan_challenger' END);
  IF grant_end IS NULL OR NOT v2.reserve_claimed_turn(target_turn, target_digest, set_digest) THEN RETURN NULL; END IF;
  granted := clock_timestamp();
  SELECT w.ends_at INTO window_end FROM v2.reasoning_windows w WHERE (w.scope_id, w.window_id, w.lane) = (s, t.window_id, 'g3');
  expires := LEAST(window_end, grant_end, a.expires_at, granted + lease_ms * interval '1 millisecond');
  IF expires <= granted THEN RAISE EXCEPTION 'claimed_planning_deadline' USING ERRCODE = '22023'; END IF;
  INSERT INTO v2.telegram_planning_starts VALUES (s, target_turn, t.invocation_id, a.worker_actor, a.worker_principal, lease_key,
    granted, expires, 'pending', NULL, NULL, NULL);
  RETURN jsonb_build_object('leaseId', lease_key, 'remainingMs', extract(epoch FROM (expires - granted)) * 1000);
END $$;
ALTER FUNCTION v2.start_claimed_turn(text,text,text,integer) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.start_claimed_turn(text,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.start_claimed_turn(text,text,text,integer) TO v2_app;

-- 3. Trusted facts. The receipt writer (the launcher side, provisioning identity) stores the immutable settlement of an
-- observed turn, bound to the observation envelope's digest; the stop verifier stores a terminal proof. v2_app holds no
-- privilege on either table: the worker reaches them only through `settle_claimed_turn` and `claimed_turn_state`.
CREATE TABLE v2.telegram_planning_receipts (
  scope_id text NOT NULL,
  turn_id v2.id NOT NULL,
  envelope_digest v2.digest NOT NULL,
  settlement jsonb NOT NULL CHECK (jsonb_typeof(settlement) = 'object' AND settlement->>'kind' = 'settlement'
    AND settlement->>'outcome' IN ('succeeded', 'failed')),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, turn_id),
  FOREIGN KEY (scope_id, turn_id) REFERENCES v2.telegram_planning_starts (scope_id, turn_id)
);
CREATE TABLE v2.telegram_planning_stop_proofs (
  scope_id text NOT NULL,
  proof_id v2.id NOT NULL,
  turn_id v2.id NOT NULL,
  invocation_id v2.id NOT NULL,
  lease_id v2.id NOT NULL,
  launcher_manifest_id v2.id NOT NULL,
  provider_request_id v2.id,
  terminal_state text NOT NULL CHECK (terminal_state IN ('provider_terminal', 'session_ended')),
  evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object' AND evidence ?& ARRAY['evidenceId', 'revision', 'digest']),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, proof_id),
  UNIQUE (scope_id, turn_id),
  FOREIGN KEY (scope_id, turn_id) REFERENCES v2.telegram_planning_starts (scope_id, turn_id),
  CHECK ((terminal_state = 'provider_terminal') = (provider_request_id IS NOT NULL))
);
ALTER TABLE v2.telegram_planning_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_stop_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_stop_proofs FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.telegram_planning_receipts, v2.telegram_planning_stop_proofs FROM PUBLIC;
CREATE POLICY telegram_planning_receipt_definer ON v2.telegram_planning_receipts TO v2_policy
  USING (scope_id = v2.selected_scope()) WITH CHECK (scope_id = v2.selected_scope());
CREATE POLICY telegram_planning_proof_definer ON v2.telegram_planning_stop_proofs TO v2_policy
  USING (scope_id = v2.selected_scope()) WITH CHECK (scope_id = v2.selected_scope());
GRANT SELECT, INSERT ON v2.telegram_planning_receipts, v2.telegram_planning_stop_proofs TO v2_policy;

-- tgp1b-cap.md §2: the provider request a dispatched turn produced, bound by the independent provider adapter (its own
-- UID and credential) the moment the provider returns the ID, never by the worker (for the Claude CLI: the session the
-- launcher supervisor ran). A request ID is bound to one turn only,
-- so a real generation of another turn can never settle this one. The receipt verifier reads it back by this ID.
CREATE TABLE v2.telegram_planning_provider_requests (
  scope_id text NOT NULL,
  turn_id v2.id NOT NULL,
  invocation_id v2.id NOT NULL,
  lease_id v2.id NOT NULL,
  provider_request_id v2.id NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, turn_id),
  UNIQUE (scope_id, provider_request_id),
  FOREIGN KEY (scope_id, turn_id) REFERENCES v2.telegram_planning_starts (scope_id, turn_id)
);
ALTER TABLE v2.telegram_planning_provider_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_provider_requests FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.telegram_planning_provider_requests FROM PUBLIC;
CREATE POLICY telegram_planning_provider_request_definer ON v2.telegram_planning_provider_requests TO v2_policy
  USING (scope_id = v2.selected_scope()) WITH CHECK (scope_id = v2.selected_scope());
GRANT SELECT, INSERT ON v2.telegram_planning_provider_requests TO v2_policy;

CREATE FUNCTION v2.record_telegram_planning_provider_request(target_turn text, lease_key text, provider_request text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  saved v2.telegram_planning_provider_requests;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' OR st.lease_id::text IS DISTINCT FROM lease_key OR st.reconciliation IS NOT NULL THEN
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
ALTER FUNCTION v2.record_telegram_planning_provider_request(text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_provider_request(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_provider_request(text,text,text) TO v2_provision;

CREATE FUNCTION v2.claimed_provider_request(target_turn text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT r.provider_request_id::text FROM v2.telegram_planning_provider_requests r
  WHERE (r.scope_id, r.turn_id) = (v2.selected_scope(), target_turn)
$$;
ALTER FUNCTION v2.claimed_provider_request(text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.claimed_provider_request(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_provider_request(text) TO v2_provision;

CREATE FUNCTION v2.record_telegram_planning_receipt(target_turn text, envelope text, settlement_body jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  inv jsonb;
  saved v2.telegram_planning_receipts;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  -- Bound to the observation the worker sealed for this start: a receipt for any other envelope is refused, so a wrong
  -- digest can never be stored first and wedge the settlement.
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' OR st.reconciliation IS NOT NULL OR st.observation IS NULL
      OR st.observation->>'digest' IS DISTINCT FROM envelope THEN
    RETURN false;
  END IF;
  SELECT r.body INTO inv FROM v2.usage_reservations r WHERE (r.scope_id, r.invocation_id) = (s, st.invocation_id);
  IF jsonb_typeof(settlement_body) IS DISTINCT FROM 'object' OR settlement_body->'invocation' IS DISTINCT FROM inv
      OR settlement_body->>'recordId' IS DISTINCT FROM v2.g5_canonical_digest(jsonb_build_object('invocation', inv, 'kind', 'settlement'))
      OR settlement_body->>'kind' IS DISTINCT FROM 'settlement' OR settlement_body->>'outcome' NOT IN ('succeeded', 'failed') THEN
    RAISE EXCEPTION 'telegram_planning_receipt_invalid' USING ERRCODE = '22023';
  END IF;
  -- The facts are the independent readback of exactly the run the adapter bound to this turn: its provider request (a
  -- generation), or for a run with no provider-side ID (a Claude CLI session, a refusal before any generation) the
  -- identity the adapter or launcher supervisor bound, with no request ID claimed in the settlement.
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r
      WHERE (r.scope_id, r.turn_id, r.invocation_id, r.lease_id) = (s, target_turn, st.invocation_id, st.lease_id)
        AND (settlement_body->>'providerRequestId' IS NULL OR r.provider_request_id::text = settlement_body->>'providerRequestId')) THEN
    RETURN false;
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_receipts x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    -- A verifier retry with the same facts converges on the stored record (its first recordedAt).
    IF saved.envelope_digest::text = envelope AND (saved.settlement - 'recordedAt') = (settlement_body - 'recordedAt') THEN RETURN true; END IF;
    RAISE EXCEPTION 'telegram_planning_receipt_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.telegram_planning_receipts (scope_id, turn_id, envelope_digest, settlement) VALUES (s, target_turn, envelope, settlement_body);
  RETURN true;
END $$;
ALTER FUNCTION v2.record_telegram_planning_receipt(text,text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_receipt(text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_receipt(text,text,jsonb) TO v2_provision;

-- A Claude CLI stop is the launcher supervisor's confirmation that the session ended; an OpenRouter stop is a terminal
-- receipt or authenticated readback of exactly this request. A local exit, timeout, lost ACK or 404 is not a proof.
CREATE FUNCTION v2.record_telegram_planning_stop_proof(target_turn text, proof text, launcher text, provider_request text,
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
  IF launcher IS DISTINCT FROM t.tool_manifest_id::text
      OR terminal IS DISTINCT FROM (CASE t.body#>>'{invocation,route}' WHEN 'api' THEN 'provider_terminal' ELSE 'session_ended' END)
      OR jsonb_typeof(evidence_ref) IS DISTINCT FROM 'object' OR evidence_ref->>'digest' !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'telegram_planning_stop_proof_invalid' USING ERRCODE = '22023';
  END IF;
  IF terminal = 'provider_terminal' AND EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r
      WHERE (r.scope_id, r.turn_id) = (s, target_turn) AND r.provider_request_id::text IS DISTINCT FROM provider_request) THEN
    RAISE EXCEPTION 'telegram_planning_stop_proof_invalid' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_stop_proofs x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    IF (saved.proof_id::text, saved.launcher_manifest_id::text, saved.provider_request_id::text, saved.terminal_state, saved.evidence)
        IS NOT DISTINCT FROM (proof, launcher, provider_request, terminal, evidence_ref) THEN RETURN true; END IF;
    RAISE EXCEPTION 'telegram_planning_stop_proof_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.telegram_planning_stop_proofs (scope_id, proof_id, turn_id, invocation_id, lease_id, launcher_manifest_id,
      provider_request_id, terminal_state, evidence)
    VALUES (s, proof, target_turn, st.invocation_id, st.lease_id, launcher, provider_request, terminal, evidence_ref);
  RETURN true;
END $$;
ALTER FUNCTION v2.record_telegram_planning_stop_proof(text,text,text,text,text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_stop_proof(text,text,text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_stop_proof(text,text,text,text,text,jsonb) TO v2_provision;

-- The worker no longer closes a start with a proof of its own.
DROP FUNCTION v2.reconcile_telegram_planning_start(text,jsonb);
CREATE FUNCTION v2.reconcile_claimed_start(target_turn text, proof text) RETURNS text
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
  IF NOT FOUND OR (p.turn_id, p.invocation_id, p.lease_id) IS DISTINCT FROM (st.turn_id, st.invocation_id, st.lease_id) THEN
    RETURN 'unproven';
  END IF;
  UPDATE v2.telegram_planning_starts SET reconciliation = p.evidence || jsonb_build_object('proofId', p.proof_id)
    WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN 'reconciled';
END $$;
ALTER FUNCTION v2.reconcile_claimed_start(text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.reconcile_claimed_start(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.reconcile_claimed_start(text,text) TO v2_provision;

-- 4. The one settlement of a started turn, built in PostgreSQL from the stored terminal fact: the trusted receipt of
-- the observation named by `observed_digest`, a verified reconciliation (lost response, cost unknown) or an absent
-- start (not reported). Runs after a revoke or expiry too. A replay returns the stored record; other facts conflict.
CREATE FUNCTION v2.claimed_unobserved_settlement(inv jsonb, outcome text, reason text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  WITH u AS (SELECT jsonb_build_object('status', 'unknown', 'reason', reason) AS unit)
  SELECT jsonb_build_object('version', 1, 'kind', 'settlement', 'invocation', inv,
    'recordId', v2.g5_canonical_digest(jsonb_build_object('invocation', inv, 'kind', 'settlement')),
    'recordedAt', v2.iso_instant(clock_timestamp()), 'outcome', outcome, 'served', NULL, 'servedSource', NULL,
    'providerRequestId', NULL,
    'units', jsonb_build_object('inputTokens', u.unit, 'outputTokens', u.unit, 'cacheReadTokens', u.unit, 'cacheWriteTokens', u.unit,
      'reasoningTokens', u.unit, 'cliMilliseconds', u.unit, 'inputAccounting', 'unknown', 'outputAccounting', 'unknown'),
    'raw', jsonb_build_array(jsonb_build_object('source', 'unavailable', 'reason', reason)),
    'cost', jsonb_build_object('kind', 'unknown', 'reason', reason))
  FROM u
$$;
REVOKE ALL ON FUNCTION v2.claimed_unobserved_settlement(jsonb,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_unobserved_settlement(jsonb,text,text) TO v2_policy;

CREATE FUNCTION v2.settle_claimed_turn(target_turn text, observed_digest text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  u v2.usage_reservations;
  saved jsonb;
  rec jsonb;
  receipt v2.telegram_planning_receipts;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn)
    AND (x.actor_id::text, x.principal_id::text) = (v2.setting('actor'), v2.setting('principal')) FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT * INTO u FROM v2.usage_reservations x WHERE (x.scope_id, x.invocation_id) = (s, st.invocation_id);
  PERFORM v2.lock_budget(u.account_id, s, u.goal_id);
  IF st.observation IS NOT NULL AND observed_digest IS DISTINCT FROM st.observation->>'digest' THEN
    RAISE EXCEPTION 'telegram_planning_settlement_conflict' USING ERRCODE = '23505';
  END IF;
  IF st.observation IS NOT NULL THEN
    SELECT * INTO receipt FROM v2.telegram_planning_receipts x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF receipt.envelope_digest::text <> observed_digest THEN
      RAISE EXCEPTION 'telegram_planning_settlement_conflict' USING ERRCODE = '23505';
    END IF;
    rec := receipt.settlement;
  ELSIF st.reconciliation IS NOT NULL THEN
    rec := v2.claimed_unobserved_settlement(u.body, 'lost_response', 'lost_response');
  ELSIF st.dispatch_state = 'absent' OR (st.dispatch_state = 'pending' AND st.lease_expires_at <= clock_timestamp()) THEN
    IF st.dispatch_state = 'pending' THEN
      UPDATE v2.telegram_planning_starts SET dispatch_state = 'absent' WHERE (scope_id, turn_id) = (s, target_turn);
    END IF;
    rec := v2.claimed_unobserved_settlement(u.body, 'failed', 'not_reported');
  ELSE
    RETURN NULL;
  END IF;
  SELECT l.body INTO saved FROM v2.usage_ledger l WHERE (l.scope_id, l.invocation_id, l.kind) = (s, st.invocation_id, 'settlement');
  IF saved IS NOT NULL THEN
    IF (saved - 'recordedAt') = (rec - 'recordedAt') THEN RETURN saved; END IF;
    RAISE EXCEPTION 'telegram_planning_settlement_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.usage_ledger (scope_id, invocation_id, account_id, record_id, kind, provider_request_id, goal_id, plan_id, task_id,
      adjusts_id, body)
    VALUES (s, st.invocation_id, u.account_id, rec->>'recordId', 'settlement', rec->>'providerRequestId', NULL, NULL, NULL, NULL, rec);
  RETURN rec;
END $$;
ALTER FUNCTION v2.settle_claimed_turn(text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.settle_claimed_turn(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.settle_claimed_turn(text,text) TO v2_app;

-- The worker's readback of its own started turn by turn ID (no direct join of the finance tables).
CREATE FUNCTION v2.claimed_turn_state(target_turn text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT jsonb_build_object('dispatchState', st.dispatch_state, 'observation', st.observation, 'author', st.author,
    'reconciled', st.reconciliation IS NOT NULL, 'invocation', u.body, 'settlement', l.body,
    'receipt', r.envelope_digest IS NOT NULL,
    'leaseRemainingMs', GREATEST(0, ceil(extract(epoch FROM (st.lease_expires_at - clock_timestamp())) * 1000))::float8)
  FROM v2.telegram_planning_starts st
  JOIN v2.usage_reservations u ON (u.scope_id, u.invocation_id) = (st.scope_id, st.invocation_id)
  LEFT JOIN v2.usage_ledger l ON (l.scope_id, l.invocation_id, l.kind) = (st.scope_id, st.invocation_id, 'settlement')
  LEFT JOIN v2.telegram_planning_receipts r ON (r.scope_id, r.turn_id) = (st.scope_id, st.turn_id)
  WHERE st.scope_id = v2.selected_scope() AND st.turn_id = target_turn
    AND (st.actor_id::text, st.principal_id::text) = (v2.setting('actor'), v2.setting('principal'))
$$;
ALTER FUNCTION v2.claimed_turn_state(text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.claimed_turn_state(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_turn_state(text) TO v2_app;

-- 5. The facts a claimed turn is built from, read for the worker by a definer (PG-A 51829893623): the Goal's direct
-- intake input carries no artifact document a worker grant could reach (`can_artifact` is false for it), so the worker
-- session never sees that binding under RLS. Only the worker's own attempt (own_attempt: actor, principal, channel,
-- role, environment) is read; the result is exactly what `prepare_telegram_planning_turn` later checks.
CREATE FUNCTION v2.claimed_turn_facts(target_attempt text, target_plan text, target_grant text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  a v2.telegram_planning_attempts;
  snap v2.telegram_planning_snapshots;
  input record;
  inputs integer;
BEGIN
  IF NOT v2.owned(s, 'command') THEN RETURN NULL; END IF;
  a := v2.telegram_planning_own_attempt(target_attempt, target_plan, target_grant);
  IF a.attempt_id IS NULL THEN RETURN NULL; END IF;
  SELECT * INTO snap FROM v2.telegram_planning_snapshots x WHERE (x.scope_id, x.attempt_id) = (s, target_attempt);
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT count(*) INTO inputs FROM v2.goal_evidence_bindings b WHERE (b.scope_id, b.goal_id, b.artifact_scope_id, b.brain_id) = (s, a.goal_id, s, 'telegram-intake')
    AND b.origin->>'kind' = 'input';
  IF inputs <> 1 THEN RETURN NULL; END IF;
  SELECT b.brain_id, b.evidence_id, b.revision, b.digest INTO input FROM v2.goal_evidence_bindings b
    WHERE (b.scope_id, b.goal_id, b.artifact_scope_id, b.brain_id) = (s, a.goal_id, s, 'telegram-intake') AND b.origin->>'kind' = 'input';
  RETURN jsonb_build_object('goalId', a.goal_id, 'lineage', a.create_lineage::text, 'sequence', a.create_sequence::bigint,
    'token', a.create_token::text, 'repositoryId', snap.repository_id, 'commitId', snap.commit_id, 'files', snap.files,
    'input', jsonb_build_object('brain', input.brain_id, 'evidenceId', input.evidence_id, 'revision', input.revision::bigint,
      'digest', input.digest));
END $$;
ALTER FUNCTION v2.claimed_turn_facts(text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.claimed_turn_facts(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_turn_facts(text,text,text) TO v2_app;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
