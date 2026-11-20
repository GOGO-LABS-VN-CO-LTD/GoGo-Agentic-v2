-- One cumulative window covers G3 critique and benchmark invocations.
ALTER TABLE v2.reasoning_windows
  ADD COLUMN lane text NOT NULL DEFAULT 'g2' CHECK (lane IN ('g2', 'g3')),
  ADD COLUMN reserved_micros integer NOT NULL DEFAULT 0 CHECK (
    reserved_micros BETWEEN 0 AND openrouter_cap_micros
  );

CREATE OR REPLACE FUNCTION v2.reserve_g2_cli(window_key text) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2 AS $$
  WITH used AS (
    UPDATE v2.reasoning_windows SET calls=calls+1
    WHERE scope_id=v2.selected_scope() AND window_id=window_key AND lane='g2'
      AND clock_timestamp() >= starts_at AND clock_timestamp() < ends_at AND calls<max_calls
    RETURNING 1
  )
  SELECT EXISTS (SELECT 1 FROM used)
$$;

CREATE TABLE v2.g3_reservations (
  scope_id text NOT NULL,
  invocation_id v2.id NOT NULL,
  window_id v2.id NOT NULL,
  micros integer NOT NULL CHECK (micros BETWEEN 0 AND 5000000),
  PRIMARY KEY (scope_id,invocation_id),
  FOREIGN KEY (scope_id,window_id) REFERENCES v2.reasoning_windows,
  FOREIGN KEY (scope_id,invocation_id) REFERENCES v2.usage_reservations
);
ALTER TABLE v2.g3_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g3_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY g3_read ON v2.g3_reservations FOR SELECT TO v2_owner,v2_app
  USING (v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'));
CREATE POLICY g3_insert ON v2.g3_reservations FOR INSERT TO v2_owner
  WITH CHECK (v2.owned(scope_id,'command') AND v2.owned(scope_id,'finance'));
GRANT SELECT ON v2.g3_reservations TO v2_app;

CREATE FUNCTION v2.reserve_g3(window_key text, invocation_key text, ceiling_micros integer) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2 AS $$
  WITH used AS (
    UPDATE v2.reasoning_windows SET calls=calls+1, reserved_micros=reserved_micros+ceiling_micros
    WHERE scope_id=v2.selected_scope() AND window_id=window_key AND lane='g3'
      AND ceiling_micros BETWEEN 0 AND openrouter_cap_micros-reserved_micros
      AND clock_timestamp() >= starts_at AND clock_timestamp() < ends_at AND calls<max_calls
    RETURNING scope_id,window_id
  ), booked AS (
    INSERT INTO v2.g3_reservations (scope_id, invocation_id, window_id, micros)
    SELECT scope_id,invocation_key,window_id,ceiling_micros FROM used
    RETURNING 1
  )
  SELECT EXISTS (SELECT 1 FROM booked)
$$;
REVOKE ALL ON FUNCTION v2.reserve_g3(text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.reserve_g3(text,text,integer) TO v2_app;

CREATE TABLE v2.benchmark_records (
  scope_id text NOT NULL REFERENCES v2.scopes,
  seal_digest v2.id NOT NULL,
  stage text NOT NULL CHECK (stage IN ('claimed','result')),
  body jsonb NOT NULL CHECK (jsonb_typeof(body)='object'),
  PRIMARY KEY (scope_id,seal_digest,stage),
  UNIQUE (seal_digest,stage)
);
ALTER TABLE v2.benchmark_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.benchmark_records FORCE ROW LEVEL SECURITY;
CREATE POLICY benchmark_records_scope ON v2.benchmark_records TO v2_app
  USING (v2.owned(scope_id,'command')) WITH CHECK (v2.owned(scope_id,'command'));
GRANT SELECT, INSERT ON v2.benchmark_records TO v2_app;
