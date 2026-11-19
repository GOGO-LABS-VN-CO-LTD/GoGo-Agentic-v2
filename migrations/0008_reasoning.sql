-- A trusted Activity can yield a claim before it begins dispatch.
GRANT DELETE ON v2.reasoning_segments TO v2_app;

-- Append-only records. Each DB transaction checks tenant and Goal before inserting.
CREATE TABLE v2.reasoning_turns (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  stage text NOT NULL CHECK (stage IN ('prepared', 'observed', 'checkpoint')),
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
  PRIMARY KEY (scope_id, goal_id, sequence, stage),
  FOREIGN KEY (scope_id, goal_id, sequence) REFERENCES v2.reasoning_segments(scope_id,goal_id,sequence)
);
ALTER TABLE v2.reasoning_turns ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.reasoning_turns FORCE ROW LEVEL SECURITY;
CREATE POLICY reasoning_turn_scope ON v2.reasoning_turns TO v2_app
  USING (v2.owned(scope_id,'command')) WITH CHECK (v2.owned(scope_id,'command'));
GRANT SELECT, INSERT ON v2.reasoning_turns TO v2_app;

-- The provisioner authorizes a single bounded G2 window. Reservations are
-- cumulative for the window, including attempts whose settlement is unknown.
CREATE TABLE v2.reasoning_windows (
  scope_id text NOT NULL REFERENCES v2.scopes(scope_id),
  window_id v2.id NOT NULL,
  starts_at timestamptz NOT NULL,
  ends_at timestamptz NOT NULL CHECK (ends_at > starts_at),
  max_calls integer NOT NULL CHECK (max_calls BETWEEN 1 AND 20),
  openrouter_cap_micros integer NOT NULL CHECK (openrouter_cap_micros BETWEEN 0 AND 5000000),
  calls integer NOT NULL DEFAULT 0 CHECK (calls BETWEEN 0 AND max_calls),
  PRIMARY KEY (scope_id, window_id),
  CHECK (ends_at - starts_at <= interval '1 day'),
  EXCLUDE USING gist (tstzrange(starts_at,ends_at,'[)') WITH &&)
);
ALTER TABLE v2.reasoning_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.reasoning_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY reasoning_window_read ON v2.reasoning_windows FOR SELECT TO v2_app, v2_owner
  USING (v2.owned(scope_id, 'command'));
CREATE POLICY reasoning_window_provision ON v2.reasoning_windows FOR INSERT TO v2_provision
  WITH CHECK (true);
-- The reservation function runs as v2_owner and still needs a broker binding under forced RLS.
CREATE POLICY reasoning_window_reserve ON v2.reasoning_windows FOR UPDATE TO v2_owner
  USING (v2.owned(scope_id, 'finance') AND v2.owned(scope_id, 'command'))
  WITH CHECK (v2.owned(scope_id, 'finance') AND v2.owned(scope_id, 'command'));
GRANT SELECT ON v2.reasoning_windows TO v2_app;
GRANT INSERT ON v2.reasoning_windows TO v2_provision;
CREATE FUNCTION v2.reserve_g2_cli(window_key text) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2 AS $$
  WITH used AS (
    UPDATE v2.reasoning_windows SET calls=calls+1
    WHERE scope_id=v2.selected_scope() AND window_id=window_key
      AND clock_timestamp() >= starts_at AND clock_timestamp() < ends_at AND calls<max_calls
    RETURNING 1
  )
  SELECT EXISTS (SELECT 1 FROM used)
$$;
REVOKE ALL ON FUNCTION v2.reserve_g2_cli(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.reserve_g2_cli(text) TO v2_app;

-- Trusted ingress provisions only the exact approved Run, attempt and args for
-- a workflow turn. No agent or serving application role can insert requests.
CREATE TABLE v2.reasoning_requests (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
  PRIMARY KEY (scope_id,goal_id,sequence),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals(scope_id,goal_id)
);
ALTER TABLE v2.reasoning_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.reasoning_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY reasoning_request_read ON v2.reasoning_requests FOR SELECT TO v2_app USING (v2.owned(scope_id,'command'));
CREATE POLICY reasoning_request_provision ON v2.reasoning_requests FOR INSERT TO v2_provision WITH CHECK (true);
GRANT SELECT ON v2.reasoning_requests TO v2_app;
GRANT INSERT ON v2.reasoning_requests TO v2_provision;

CREATE TABLE v2.reasoning_notices (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  attempt v2.id NOT NULL,
  provider text NOT NULL CHECK (provider IN ('codex','claude')),
  code v2.id NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id,goal_id,sequence,attempt,code),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals(scope_id,goal_id)
);
ALTER TABLE v2.reasoning_notices ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.reasoning_notices FORCE ROW LEVEL SECURITY;
CREATE POLICY reasoning_notice_scope ON v2.reasoning_notices TO v2_app
  USING (v2.owned(scope_id,'command')) WITH CHECK (v2.owned(scope_id,'command'));
GRANT SELECT, INSERT ON v2.reasoning_notices TO v2_app;
