-- TGP-P1b (#574, tgp1b-3c-review.md): the trusted side of a claimed turn on two commissioned identities, and the proof
-- checks made null-safe and binding-exact where they are consumed.
-- * `v2_planner_adapter` (the provider adapter) holds only the dispatch compare-and-set and its own first-hand bind.
--   `v2_planner_verifier` (receipt verifier and reconciler) holds receipt, recovery, stop proof, reconciliation and hold
--   alerts. `v2_provision` loses all of them, so the adapter can never attest its own recovery or stop. Both roles are
--   provisioned outside migrations (deploy/g5/bootstrap.sql, as 0035's Brain roles); their logins are an Owner item.
-- * Evidence references (evidence ID, revision, digest) are checked with predicates that never yield SQL NULL: a JSON
--   null, a number where a string belongs or an extra key is refused at the definer boundary.
-- * A stored `provider_terminal` proof closes a dispatched start only while the exact binding (turn, invocation, lease,
--   request ID) exists: a proof admitted under 0117 without a binding no longer reconciles after this upgrade.

DO $$
DECLARE
  entry text;
BEGIN
  FOREACH entry IN ARRAY ARRAY['v2_planner_adapter', 'v2_planner_verifier'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = entry
      AND NOT r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls
      AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication)
      OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname <> entry AND pg_has_role(entry, r.oid, 'MEMBER'))
    THEN
      RAISE EXCEPTION 'telegram_planning_role_not_hardened' USING ERRCODE = '42501';
    END IF;
  END LOOP;
  IF EXISTS (
    SELECT 1 FROM unnest(ARRAY['v2_owner', 'v2_policy', 'v2_app', 'v2_runtime_admin', 'v2_provision', 'v2_recovery',
      'v2_planner_adapter', 'v2_planner_verifier']) entry(role_name)
    CROSS JOIN unnest(ARRAY['v2_planner_adapter', 'v2_planner_verifier']) trusted(role_name)
    WHERE entry.role_name <> trusted.role_name AND pg_has_role(entry.role_name, trusted.role_name, 'MEMBER')
  ) THEN
    RAISE EXCEPTION 'telegram_planning_role_membership' USING ERRCODE = '42501';
  END IF;
END
$$;

GRANT USAGE ON SCHEMA v2 TO v2_planner_adapter, v2_planner_verifier;
GRANT CREATE ON SCHEMA v2 TO v2_policy;

-- An evidence reference exactly as EvidenceRefSchema: three keys, a string ID, a non-negative integer revision and a
-- lowercase SHA-256 digest. Never NULL.
CREATE FUNCTION v2.claimed_evidence_valid(evidence jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE(jsonb_typeof(evidence) = 'object'
    AND (SELECT count(*) FROM jsonb_object_keys(evidence)) = 3
    AND jsonb_typeof(evidence->'evidenceId') = 'string' AND (evidence->>'evidenceId') ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
    AND jsonb_typeof(evidence->'revision') = 'number' AND (evidence->>'revision') ~ '^(0|[1-9][0-9]{0,15})$'
    AND jsonb_typeof(evidence->'digest') = 'string' AND (evidence->>'digest') ~ '^[0-9a-f]{64}$', false)
$$;
REVOKE ALL ON FUNCTION v2.claimed_evidence_valid(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_evidence_valid(jsonb) TO v2_policy;

-- 0120 recovery, with the correlation, the request ID and the evidence validated null-safe.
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
      OR st.lease_expires_at > clock_timestamp() THEN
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

-- 0120 stop proof, with the evidence validated null-safe.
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
      OR NOT v2.claimed_evidence_valid(evidence_ref) THEN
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

-- 0117 reconciliation: a stored proof is consumed only if it is still well formed and, for `provider_terminal`, the exact
-- binding of this turn, invocation, lease and request ID exists now.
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
  IF NOT FOUND OR (p.turn_id, p.invocation_id, p.lease_id) IS DISTINCT FROM (st.turn_id, st.invocation_id, st.lease_id)
      OR NOT v2.claimed_evidence_valid(p.evidence)
      OR (p.terminal_state = 'provider_terminal' AND NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r
        WHERE (r.scope_id, r.turn_id, r.invocation_id, r.lease_id) = (s, st.turn_id, st.invocation_id, st.lease_id)
          AND p.provider_request_id IS NOT NULL AND r.provider_request_id = p.provider_request_id)) THEN
    RETURN 'unproven';
  END IF;
  UPDATE v2.telegram_planning_starts SET reconciliation = p.evidence || jsonb_build_object('proofId', p.proof_id)
    WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN 'reconciled';
END $$;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;

-- The two commissioned identities. CREATE OR REPLACE keeps grants, so every moved definer is revoked from v2_provision.
REVOKE EXECUTE ON FUNCTION v2.dispatch_claimed_turn(text,text), v2.record_telegram_planning_provider_request(text,text,text),
  v2.claimed_provider_request(text), v2.record_telegram_planning_receipt(text,text,jsonb),
  v2.record_telegram_planning_stop_proof(text,text,text,text,text,jsonb), v2.reconcile_claimed_start(text,text),
  v2.recover_telegram_planning_provider_request(text,text,text,jsonb), v2.raise_claimed_hold_alerts() FROM v2_provision;
GRANT EXECUTE ON FUNCTION v2.dispatch_claimed_turn(text,text), v2.record_telegram_planning_provider_request(text,text,text)
  TO v2_planner_adapter;
GRANT EXECUTE ON FUNCTION v2.claimed_provider_request(text), v2.record_telegram_planning_receipt(text,text,jsonb),
  v2.record_telegram_planning_stop_proof(text,text,text,text,text,jsonb), v2.reconcile_claimed_start(text,text),
  v2.recover_telegram_planning_provider_request(text,text,text,jsonb), v2.raise_claimed_hold_alerts() TO v2_planner_verifier;
