CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA public;
ALTER TABLE v2.reasoning_windows DROP CONSTRAINT reasoning_windows_tstzrange_excl,
  ADD CONSTRAINT reasoning_windows_scope_lane_excl EXCLUDE USING gist
    (scope_id public.gist_text_ops WITH =, lane public.gist_text_ops WITH =, tstzrange(starts_at,ends_at,'[)') WITH &&);

-- Keep legacy window and manifest rows intact when recording a binding.
CREATE TABLE v2.budget_accounts (
  account_id v2.id PRIMARY KEY,
  max_calls integer NOT NULL CHECK (max_calls > 0),
  cap_micros bigint NOT NULL CHECK (cap_micros >= 0)
);
CREATE TABLE v2.budget_window_bindings (
  scope_id text NOT NULL,
  window_id v2.id NOT NULL,
  lane text NOT NULL CHECK (lane = 'g3'),
  goal_id v2.id NOT NULL,
  logical_run_id v2.id NOT NULL,
  generation integer NOT NULL CHECK (generation >= 0),
  predecessor_window_id v2.id,
  authorized_cap_ref v2.digest NOT NULL,
  account_id v2.id NOT NULL REFERENCES v2.budget_accounts,
  cost_center_id v2.id NOT NULL,
  max_calls integer NOT NULL CHECK (max_calls > 0),
  cap_micros bigint NOT NULL CHECK (cap_micros >= 0),
  increase_nonce v2.id UNIQUE,
  increase_proof jsonb,
  PRIMARY KEY (scope_id,window_id),
  UNIQUE (scope_id,logical_run_id,lane,generation),
  UNIQUE (scope_id,goal_id,lane,generation),
  UNIQUE (scope_id,predecessor_window_id),
  UNIQUE (scope_id,logical_run_id,lane,window_id),
  FOREIGN KEY (scope_id,window_id) REFERENCES v2.reasoning_windows,
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.request_bindings (scope_id,goal_id),
  FOREIGN KEY (scope_id,logical_run_id,lane,predecessor_window_id)
    REFERENCES v2.budget_window_bindings (scope_id,logical_run_id,lane,window_id),
  CHECK ((generation = 0) = (predecessor_window_id IS NULL)),
  CHECK ((increase_nonce IS NULL) = (increase_proof IS NULL))
);
-- Pre-intake provisioning still pins the expected Goal. Later issuance
-- checks that the created Goal and its T1 request agree with this pin.
CREATE TABLE v2.pilot_window_owners (
  scope_id text NOT NULL,
  window_id v2.id NOT NULL,
  goal_id v2.id NOT NULL,
  PRIMARY KEY (scope_id,window_id),
  FOREIGN KEY (scope_id,window_id) REFERENCES v2.reasoning_windows
);
ALTER TABLE v2.pilot_window_owners ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.pilot_window_owners FORCE ROW LEVEL SECURITY;
CREATE POLICY pilot_window_owner_provision ON v2.pilot_window_owners TO v2_provision USING (true) WITH CHECK (true);
CREATE POLICY pilot_window_owner_meter ON v2.pilot_window_owners FOR SELECT TO v2_owner USING (true);
GRANT SELECT, INSERT ON v2.pilot_window_owners TO v2_provision;

CREATE INDEX g3_reservations_by_window ON v2.g3_reservations (scope_id,window_id);
CREATE INDEX g3_usage_by_account ON v2.usage_reservations (account_id,scope_id,invocation_id);

ALTER TABLE v2.budget_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.budget_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.budget_window_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.budget_window_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY account_provision ON v2.budget_accounts TO v2_provision USING (true) WITH CHECK (true);
CREATE POLICY account_meter ON v2.budget_accounts FOR SELECT TO v2_owner USING (true);
CREATE POLICY window_provision ON v2.budget_window_bindings TO v2_provision USING (true) WITH CHECK (true);
CREATE POLICY window_meter ON v2.budget_window_bindings FOR SELECT TO v2_owner USING (true);
CREATE POLICY window_read ON v2.budget_window_bindings FOR SELECT TO v2_app USING (v2.owned(scope_id,'command'));
GRANT SELECT, INSERT ON v2.budget_accounts,v2.budget_window_bindings TO v2_provision;
GRANT SELECT ON v2.budget_window_bindings TO v2_app;

-- Provision is the trusted writer and reads only the bindings needed to issue windows.
GRANT SELECT ON v2.request_bindings,v2.run_renewals TO v2_provision;
GRANT SELECT (scope_id,goal_id,workflow_key,plan_id) ON v2.goal_heads TO v2_provision;
GRANT SELECT (scope_id,goal_id,plan_id,digest,body) ON v2.plan_versions TO v2_provision;
GRANT SELECT (scope_id,goal_id,plan_id,approval_id,plan_digest,decision_sequence,task_id,body) ON v2.approvals TO v2_provision;
CREATE POLICY budget_provision_approval ON v2.approvals FOR SELECT TO v2_provision USING (true);
GRANT SELECT (scope_id,goal_id,body) ON v2.goals TO v2_provision;
CREATE POLICY budget_provision_request ON v2.request_bindings FOR SELECT TO v2_provision USING (true);
CREATE POLICY budget_provision_renewal ON v2.run_renewals FOR SELECT TO v2_provision USING (true);
CREATE POLICY budget_provision_head ON v2.goal_heads FOR SELECT TO v2_provision USING (true);
CREATE POLICY budget_provision_plan ON v2.plan_versions FOR SELECT TO v2_provision USING (true);
CREATE POLICY budget_provision_goal ON v2.goals FOR SELECT TO v2_provision USING (true);

CREATE FUNCTION v2.lock_budget(account_key text, scope_key text, goal_key text) RETURNS void
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,v2,pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(account_key, 38001));
  PERFORM pg_advisory_xact_lock(hashtextextended(scope_key || '/' || coalesce(goal_key,''), 38002));
END
$$;
GRANT EXECUTE ON FUNCTION v2.lock_budget(text,text,text) TO v2_provision;

-- Only the reservation definer aggregates across scopes. The app still reads
-- individual usage rows through its existing tenant policies.
CREATE POLICY budget_meter_bookings ON v2.g3_reservations FOR SELECT TO v2_owner USING (true);
CREATE POLICY budget_meter_usage ON v2.usage_reservations FOR SELECT TO v2_owner USING (true);
CREATE POLICY budget_meter_requests ON v2.request_bindings FOR SELECT TO v2_owner USING (scope_id=v2.selected_scope());
CREATE POLICY budget_meter_manifests ON v2.tool_manifests FOR SELECT TO v2_owner USING (scope_id=v2.selected_scope());
CREATE POLICY budget_meter_settled ON v2.usage_ledger FOR SELECT TO v2_owner USING (kind='settlement');

CREATE FUNCTION v2.owns_legacy_pilot_window(scope_key text, goal_key text, account_key text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  SELECT (v2.owned(scope_key,'command') OR pg_has_role(session_user,'v2_provision','MEMBER'))
    AND coalesce(bool_and((u.goal_id,u.account_id) IS NOT DISTINCT FROM (goal_key,account_key)),false)
  FROM v2.g3_reservations r JOIN v2.usage_reservations u USING (scope_id,invocation_id)
  WHERE r.scope_id=scope_key AND r.window_id='g5-pilot'
$$;
GRANT EXECUTE ON FUNCTION v2.owns_legacy_pilot_window(text,text,text) TO v2_app,v2_provision;

CREATE FUNCTION v2.has_g3_budget_history(scope_key text, goal_key text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.g3_reservations r JOIN v2.usage_reservations u USING (scope_id,invocation_id)
    WHERE (u.scope_id,u.goal_id)=(scope_key,goal_key))
$$;
REVOKE EXECUTE ON FUNCTION v2.has_g3_budget_history(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.has_g3_budget_history(text,text) TO v2_provision;

-- Issuance and reservation call this after taking the account and run locks.
CREATE FUNCTION v2.g3_budget_usage(account_key text, scope_key text, goal_key text)
RETURNS TABLE (account_calls bigint, account_micros numeric, run_calls bigint, run_micros numeric)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  SELECT count(*), coalesce(sum(charge),0),
    count(*) FILTER (WHERE belongs), coalesce(sum(charge) FILTER (WHERE belongs),0)
  FROM (
    SELECT u.scope_id=scope_key AND u.goal_id=goal_key AS belongs,
      CASE WHEN s.body#>>'{cost,kind}'='provider_billed' AND u.body->>'route'='api'
        THEN ceil((s.body#>>'{cost,amount}')::numeric * 1000000)
        ELSE r.micros END AS charge
    FROM v2.usage_reservations u
    JOIN v2.g3_reservations r USING (scope_id,invocation_id)
    LEFT JOIN v2.usage_ledger s
      ON (s.scope_id,s.invocation_id,s.account_id,s.kind)=(u.scope_id,u.invocation_id,u.account_id,'settlement')
    WHERE u.account_id=account_key
  ) meter
$$;
REVOKE EXECUTE ON FUNCTION v2.g3_budget_usage(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.g3_budget_usage(text,text,text) TO v2_provision;

CREATE OR REPLACE FUNCTION v2.reserve_g3(window_key text, invocation_key text, ceiling_micros integer) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
DECLARE
  scope_key text := v2.selected_scope();
  usage v2.usage_reservations%ROWTYPE;
  target v2.budget_window_bindings%ROWTYPE;
  account v2.budget_accounts%ROWTYPE;
  previous v2.g3_reservations%ROWTYPE;
  account_calls bigint;
  account_micros numeric;
  run_calls bigint;
  run_micros numeric;
  now_at timestamptz;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed'
    OR NOT (v2.owned(scope_key,'command') AND v2.owned(scope_key,'finance')) THEN RETURN false; END IF;
  SELECT * INTO usage FROM v2.usage_reservations u
    WHERE (u.scope_id,u.invocation_id)=(scope_key,invocation_key);
  IF NOT FOUND THEN RETURN false; END IF;
  IF EXISTS (SELECT 1 FROM v2.pilot_window_owners p WHERE (p.scope_id,p.window_id)=(scope_key,window_key)
    AND p.goal_id IS DISTINCT FROM usage.goal_id) THEN RETURN false; END IF;
  PERFORM v2.lock_budget(usage.account_id,scope_key,usage.goal_id);
  SELECT * INTO target FROM v2.budget_window_bindings b
    WHERE (b.scope_id,b.window_id)=(scope_key,window_key);
  IF FOUND THEN
    IF target.account_id <> usage.account_id OR target.goal_id IS DISTINCT FROM usage.goal_id
      OR target.cost_center_id IS DISTINCT FROM usage.body->>'costCenterId' THEN RETURN false; END IF;
  ELSE
    IF EXISTS (SELECT 1 FROM v2.budget_window_bindings b
      WHERE b.scope_id=scope_key AND b.goal_id=usage.goal_id) THEN RETURN false; END IF;
    -- Old per-run rows predate the explicit pin. Verify their T1 alias;
    -- the shared legacy ID needs unambiguous historical reservation evidence.
    IF EXISTS (SELECT 1 FROM v2.tool_manifests m
      WHERE m.scope_id=scope_key AND m.manifest_id='reasoning-launcher-openrouter'
        AND m.manifest_version LIKE 'launcher-v1%'
        AND m.body->>'budgetScopeId'=window_key) THEN
      IF window_key='g5-pilot' THEN
        IF NOT v2.owns_legacy_pilot_window(scope_key,usage.goal_id,usage.account_id) THEN RETURN false; END IF;
      ELSIF NOT EXISTS (SELECT 1 FROM v2.request_bindings b
        WHERE b.scope_id=scope_key AND b.goal_id=usage.goal_id AND b.request_namespace='g5-pilot'
        AND window_key=CASE WHEN b.request_id LIKE 'pilot-%' THEN 'w-'||substr(b.request_id,7)
          ELSE 'run-'||encode(sha256(convert_to(to_json(b.request_id)::text,'UTF8')),'hex') END) THEN
        RETURN false;
      END IF;
    END IF;
  END IF;
  SELECT * INTO previous FROM v2.g3_reservations r
    WHERE (r.scope_id,r.invocation_id)=(scope_key,invocation_key);
  -- A reservation is also a dispatch fence. A replay may settle it, but may
  -- never start a second provider call.
  IF FOUND THEN RETURN false; END IF;

  SELECT * INTO account FROM v2.budget_accounts a WHERE a.account_id=usage.account_id;
  IF FOUND THEN
    SELECT m.account_calls,m.account_micros,m.run_calls,m.run_micros
    INTO account_calls,account_micros,run_calls,run_micros
    FROM v2.g3_budget_usage(usage.account_id,scope_key,usage.goal_id) m;
    IF account_calls >= account.max_calls OR account_micros+ceiling_micros > account.cap_micros
      OR (target.window_id IS NOT NULL AND
        (run_calls >= target.max_calls OR run_micros+ceiling_micros > target.cap_micros)) THEN RETURN false; END IF;
  END IF;

  now_at := clock_timestamp();
  UPDATE v2.reasoning_windows w SET calls=w.calls+1, reserved_micros=w.reserved_micros+ceiling_micros
    WHERE (w.scope_id,w.window_id,w.lane)=(scope_key,window_key,'g3')
      AND ceiling_micros BETWEEN 0 AND w.openrouter_cap_micros-w.reserved_micros
      AND now_at >= w.starts_at AND now_at < w.ends_at AND w.calls < w.max_calls;
  IF NOT FOUND THEN RETURN false; END IF;
  INSERT INTO v2.g3_reservations(scope_id,invocation_id,window_id,micros)
    VALUES (scope_key,invocation_key,window_key,ceiling_micros);
  RETURN true;
END
$$;

CREATE FUNCTION v2.lock_g3_settlement() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
DECLARE
  usage v2.usage_reservations%ROWTYPE;
BEGIN
  IF NOT v2.owned(NEW.scope_id,'finance') THEN RETURN NEW; END IF;
  SELECT u.* INTO usage FROM v2.usage_reservations u JOIN v2.g3_reservations r USING (scope_id,invocation_id)
    WHERE (u.scope_id,u.invocation_id)=(NEW.scope_id,NEW.invocation_id);
  IF FOUND THEN PERFORM v2.lock_budget(usage.account_id,NEW.scope_id,usage.goal_id); END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER lock_g3_settlement BEFORE INSERT ON v2.usage_ledger
  FOR EACH ROW WHEN (NEW.kind='settlement') EXECUTE FUNCTION v2.lock_g3_settlement();
