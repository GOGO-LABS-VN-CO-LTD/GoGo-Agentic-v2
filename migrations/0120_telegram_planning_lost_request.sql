-- TGP-P1b (#574, tgp1b-3c.md Q2): a dispatched API turn whose provider request ID was lost (the adapter died between
-- the POST and the bind, or the reply carried no ID) keeps its whole reservation and raises an alert until the request
-- is correlated. TTL is an alarm, never a write-off: after `dispatched`, a timeout, a 404 or the lease end proves neither
-- that the provider stopped nor that nothing was charged. Only a pending start past its lease becomes absent (0117).
-- * A `provider_terminal` stop proof requires the binding of exactly this turn, invocation, lease and request ID: a real
--   generation of another turn on the same billing account is refused, the target turn bound or not (0117 refused a
--   mismatch only once a binding existed).
-- * A lost binding is recovered only by the verifier, with authenticated evidence that ties exactly one generation to
--   this dispatch's correlation key; nothing is ever POSTed again.
-- * Every dispatched, unbound start past its lease is listed for the reconciler as an alert (turn, lease, billing
--   account, age, micros held); the first raise is recorded once.

GRANT CREATE ON SCHEMA v2 TO v2_policy;

-- The recovery evidence of a binding the verifier restored (NULL for the adapter's own bind).
ALTER TABLE v2.telegram_planning_provider_requests ADD COLUMN recovery jsonb CHECK (recovery IS NULL OR (jsonb_typeof(recovery) = 'object'
  AND recovery ?& ARRAY['correlation', 'matches', 'providerRequestId', 'evidence'] AND recovery->'matches' = '1'::jsonb));

-- The correlation key of one dispatch: the invocation and the lease that won the adapter CAS.
CREATE FUNCTION v2.claimed_dispatch_correlation(invocation text, lease text) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT 'tgp-correlation-' || v2.g5_canonical_digest(jsonb_build_array('tgp-dispatch-correlation-v1', invocation, lease))
$$;
REVOKE ALL ON FUNCTION v2.claimed_dispatch_correlation(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_dispatch_correlation(text,text) TO v2_policy;

-- The verifier's recovery of a lost binding: a dispatched start past its lease, not reconciled, no binding yet, and the
-- authenticated correlation of exactly one generation with this dispatch. Another turn's bound ID is refused.
CREATE FUNCTION v2.recover_telegram_planning_provider_request(target_turn text, lease_key text, provider_request text,
  correlation jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  saved v2.telegram_planning_provider_requests;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'dispatched' OR st.lease_id::text IS DISTINCT FROM lease_key OR st.reconciliation IS NOT NULL
      OR st.lease_expires_at > clock_timestamp() THEN
    RETURN false;
  END IF;
  IF jsonb_typeof(correlation) IS DISTINCT FROM 'object'
      OR correlation->>'correlation' IS DISTINCT FROM v2.claimed_dispatch_correlation(st.invocation_id, st.lease_id)
      OR correlation->'matches' IS DISTINCT FROM '1'::jsonb OR correlation->>'providerRequestId' IS DISTINCT FROM provider_request
      OR jsonb_typeof(correlation->'evidence') IS DISTINCT FROM 'object'
      OR NOT (correlation->'evidence' ?& ARRAY['evidenceId', 'revision', 'digest'])
      OR correlation#>>'{evidence,digest}' !~ '^[0-9a-f]{64}$' THEN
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
ALTER FUNCTION v2.recover_telegram_planning_provider_request(text,text,text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.recover_telegram_planning_provider_request(text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.recover_telegram_planning_provider_request(text,text,text,jsonb) TO v2_provision;

-- 0117 stop proof, `provider_terminal` now bound to the stored binding of this turn (same invocation, lease and ID).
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
  IF launcher IS DISTINCT FROM t.tool_manifest_id::text
      OR terminal IS DISTINCT FROM (CASE t.body#>>'{invocation,route}' WHEN 'api' THEN 'provider_terminal' ELSE 'session_ended' END)
      OR jsonb_typeof(evidence_ref) IS DISTINCT FROM 'object' OR evidence_ref->>'digest' !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'telegram_planning_stop_proof_invalid' USING ERRCODE = '22023';
  END IF;
  IF terminal = 'provider_terminal' AND NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r
      WHERE (r.scope_id, r.turn_id, r.invocation_id, r.lease_id) = (s, target_turn, st.invocation_id, st.lease_id)
        AND r.provider_request_id::text = provider_request) THEN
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

-- The first raise of each hold alert. v2_app holds no privilege; the reconciler reads it through the definer below.
CREATE TABLE v2.telegram_planning_hold_alerts (
  scope_id text NOT NULL,
  turn_id v2.id NOT NULL,
  invocation_id v2.id NOT NULL,
  lease_id v2.id NOT NULL,
  account_id v2.id NOT NULL,
  raised_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, turn_id),
  FOREIGN KEY (scope_id, turn_id) REFERENCES v2.telegram_planning_starts (scope_id, turn_id)
);
ALTER TABLE v2.telegram_planning_hold_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_hold_alerts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.telegram_planning_hold_alerts FROM PUBLIC;
CREATE POLICY telegram_planning_hold_alert_definer ON v2.telegram_planning_hold_alerts TO v2_policy
  USING (scope_id = v2.selected_scope()) WITH CHECK (scope_id = v2.selected_scope());
GRANT SELECT, INSERT ON v2.telegram_planning_hold_alerts TO v2_policy;

-- Every held start of the selected scope (dispatched, not reconciled, lease over, no request bound), with its first
-- raise: turn, lease, billing account, age since the start and the micros its reservation holds. Repeated calls list
-- the same alerts (same raisedAt) until the binding is recovered or the start is reconciled.
CREATE FUNCTION v2.raise_claimed_hold_alerts() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
BEGIN
  INSERT INTO v2.telegram_planning_hold_alerts (scope_id, turn_id, invocation_id, lease_id, account_id)
    SELECT st.scope_id, st.turn_id, st.invocation_id, st.lease_id, u.account_id FROM v2.telegram_planning_starts st
    JOIN v2.usage_reservations u ON (u.scope_id, u.invocation_id) = (st.scope_id, st.invocation_id)
    WHERE st.scope_id = s AND st.dispatch_state = 'dispatched' AND st.reconciliation IS NULL AND st.lease_expires_at <= clock_timestamp()
      AND NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r WHERE (r.scope_id, r.turn_id) = (st.scope_id, st.turn_id))
    ORDER BY st.turn_id
  ON CONFLICT (scope_id, turn_id) DO NOTHING;
  RETURN COALESCE((SELECT jsonb_agg(jsonb_build_object('turnId', st.turn_id, 'invocationId', st.invocation_id, 'leaseId', st.lease_id,
      'billingAccountId', h.account_id, 'microsHeld', g.micros, 'startedAt', v2.iso_instant(st.started_at),
      'raisedAt', v2.iso_instant(h.raised_at),
      'ageMs', floor(GREATEST(0, extract(epoch FROM (clock_timestamp() - st.started_at)) * 1000))::bigint) ORDER BY st.turn_id)
    FROM v2.telegram_planning_starts st
    JOIN v2.telegram_planning_hold_alerts h ON (h.scope_id, h.turn_id, h.lease_id) = (st.scope_id, st.turn_id, st.lease_id)
    JOIN v2.g3_reservations g ON (g.scope_id, g.invocation_id) = (st.scope_id, st.invocation_id)
    WHERE st.scope_id = s AND st.dispatch_state = 'dispatched' AND st.reconciliation IS NULL
      AND NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r WHERE (r.scope_id, r.turn_id) = (st.scope_id, st.turn_id))),
    '[]'::jsonb);
END $$;
ALTER FUNCTION v2.raise_claimed_hold_alerts() OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.raise_claimed_hold_alerts() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.raise_claimed_hold_alerts() TO v2_provision;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
