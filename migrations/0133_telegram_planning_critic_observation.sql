-- TGP-P1b I6c-2 (#574, tgp1b-obskey-decision.md option 3, tgp1b-sealbox-decision.md (a)): critic observations are sealed
-- by the CLI supervisor to the critique attester and committed only by the supervisor's own role.
-- * record_telegram_planning_cli_observation (v2_planner_supervisor only): in one transaction, under the start-row lock,
--   the session's receipt (0124 rules: bound launched session, the Claude result names it, the pinned requested model as
--   the provider reported it) together with the sealed envelope `{version:1, keyId, digest, ciphertext}` as the start's
--   observation. The envelope digest is the canonical observation digest the receipt binds. Critic turns only.
-- * The supervisor's old receipt writer (0124) is closed: a CLI receipt without its sealed envelope can no longer commit.
-- * record_telegram_planning_observation (worker) refuses an envelope for a `claude_cli` turn, whatever its digest.
-- * claimed_turn_state projects a `claude_cli` observation as its digest only: the worker settles from the committed
--   receipt (settle_claimed_turn, unchanged) and never receives the ciphertext.
-- * telegram_planning_critic_observation: the attester's readback of one settled critic turn (session, envelope, receipt
--   digest, settlement), only for a login that is a member of v2_critique_writer (the attester), never the worker.

GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE FUNCTION v2.record_telegram_planning_cli_observation(target_turn text, session text, envelope jsonb, settlement_body jsonb)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  t v2.telegram_planning_turns;
  inv jsonb;
  saved v2.telegram_planning_receipts;
  observed text;
BEGIN
  IF jsonb_typeof(envelope) IS DISTINCT FROM 'object'
      OR (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(envelope) k) IS DISTINCT FROM ARRAY['ciphertext', 'digest', 'keyId', 'version']
      OR envelope->'version' IS DISTINCT FROM '1'::jsonb
      OR NOT COALESCE(envelope->>'keyId' ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$', false)
      OR NOT COALESCE(envelope->>'digest' ~ '^[0-9a-f]{64}$', false)
      OR jsonb_typeof(envelope->'ciphertext') IS DISTINCT FROM 'string'
      OR NOT COALESCE(envelope->>'ciphertext' ~ '^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$', false)
      OR length(envelope->>'ciphertext') NOT BETWEEN 4 AND 8388608 THEN
    RAISE EXCEPTION 'telegram_planning_critic_envelope_invalid' USING ERRCODE = '22023';
  END IF;
  observed := envelope->>'digest';
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF NOT FOUND OR t.role <> 'challenger' OR t.slot !~ '^critique-[0-9a-f]{64}$' OR t.body#>>'{invocation,route}' IS DISTINCT FROM 'claude_cli'
      OR t.invocation_id::text IS DISTINCT FROM st.invocation_id::text THEN
    RETURN false;
  END IF;
  IF st.dispatch_state <> 'dispatched' OR st.reconciliation IS NOT NULL
      OR (st.observation IS NOT NULL AND st.observation IS DISTINCT FROM envelope)
      OR NOT EXISTS (SELECT 1 FROM v2.telegram_planning_cli_sessions c
        WHERE (c.scope_id, c.turn_id, c.invocation_id, c.lease_id) = (s, target_turn, st.invocation_id, st.lease_id)
          AND c.session_id::text = session AND c.launched_at IS NOT NULL) THEN
    RETURN false;
  END IF;
  SELECT r.body INTO inv FROM v2.usage_reservations r WHERE (r.scope_id, r.invocation_id) = (s, st.invocation_id);
  -- 0124 F-02, unchanged: the facts are this session's own.
  IF NOT COALESCE(settlement_body#>>'{raw,0,source}' = 'unavailable' OR (settlement_body#>>'{raw,0,source}' = 'claude_result'
        AND settlement_body#>>'{raw,0,eventId}' = session), false)
      OR (settlement_body->>'outcome' = 'succeeded' AND (settlement_body->'served' IS DISTINCT FROM inv->'requested'
        OR settlement_body->>'servedSource' IS DISTINCT FROM 'provider_reported')) THEN
    RAISE EXCEPTION 'telegram_planning_receipt_invalid' USING ERRCODE = '22023';
  END IF;
  IF jsonb_typeof(settlement_body) IS DISTINCT FROM 'object'
      OR settlement_body->'invocation' IS DISTINCT FROM inv OR inv->>'route' IS DISTINCT FROM 'claude_cli'
      OR settlement_body->>'recordId' IS DISTINCT FROM v2.g5_canonical_digest(jsonb_build_object('invocation', inv, 'kind', 'settlement'))
      OR settlement_body->>'kind' IS DISTINCT FROM 'settlement'
      -- A missing or JSON-null outcome is SQL NULL: the test must be TRUE, not merely not FALSE (tgp1b-slice2-rulings.md).
      OR NOT COALESCE(settlement_body->>'outcome' IN ('succeeded', 'failed'), false)
      OR jsonb_typeof(settlement_body->'providerRequestId') IS DISTINCT FROM 'null' THEN
    RAISE EXCEPTION 'telegram_planning_receipt_invalid' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_receipts x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    IF saved.envelope_digest::text = observed AND (saved.settlement - 'recordedAt') = (settlement_body - 'recordedAt')
        AND st.observation = envelope THEN
      RETURN true;
    END IF;
    RAISE EXCEPTION 'telegram_planning_receipt_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.telegram_planning_receipts (scope_id, turn_id, envelope_digest, settlement) VALUES (s, target_turn, observed, settlement_body);
  UPDATE v2.telegram_planning_starts SET observation = envelope WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN true;
END $$;
ALTER FUNCTION v2.record_telegram_planning_cli_observation(text,text,jsonb,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_cli_observation(text,text,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_cli_observation(text,text,jsonb,jsonb) TO v2_planner_supervisor;

REVOKE EXECUTE ON FUNCTION v2.record_telegram_planning_cli_receipt(text,text,text,jsonb) FROM v2_planner_supervisor;

-- The worker's observation writer (0124), with one more refusal: an envelope for a `claude_cli` turn, whatever its digest.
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
  IF EXISTS (SELECT 1 FROM v2.telegram_planning_turns t WHERE (t.scope_id, t.turn_id) = (s, target_turn)
      AND t.body#>>'{invocation,route}' = 'claude_cli') THEN
    RAISE EXCEPTION 'telegram_planning_observation_supervisor_only' USING ERRCODE = '42501';
  END IF;
  -- A missing or JSON-null digest is SQL NULL: the pattern match must be TRUE, not merely not FALSE.
  IF jsonb_typeof(envelope) IS DISTINCT FROM 'object' OR NOT COALESCE(envelope->>'digest' ~ '^[0-9a-f]{64}$', false) THEN
    RAISE EXCEPTION 'telegram_planning_observation_invalid' USING ERRCODE = '22023';
  END IF;
  IF st.observation IS NOT NULL THEN
    IF st.observation = envelope THEN RETURN 'recorded'; END IF;
    RAISE EXCEPTION 'telegram_planning_observation_conflict' USING ERRCODE = '23505';
  END IF;
  IF st.dispatch_state = 'absent' OR st.reconciliation IS NOT NULL THEN
    RAISE EXCEPTION 'telegram_planning_observation_conflict' USING ERRCODE = '23505';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_planning_turns t
      LEFT JOIN v2.telegram_planning_receipts r ON (r.scope_id, r.turn_id) = (t.scope_id, t.turn_id)
      WHERE (t.scope_id, t.turn_id) = (s, target_turn)
        AND (r.envelope_digest::text = envelope->>'digest' OR (r.turn_id IS NULL AND t.body#>>'{invocation,route}' = 'api'))) THEN
    RETURN 'mismatch';
  END IF;
  UPDATE v2.telegram_planning_starts SET observation = envelope WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN 'recorded';
END $$;

-- The worker's readback (0117), a `claude_cli` observation reduced to its digest.
CREATE OR REPLACE FUNCTION v2.claimed_turn_state(target_turn text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT jsonb_build_object('dispatchState', st.dispatch_state,
    'observation', CASE WHEN st.observation IS NOT NULL AND u.body->>'route' = 'claude_cli'
      THEN jsonb_build_object('digest', st.observation->>'digest') ELSE st.observation END,
    'author', st.author,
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

-- The attester's readback of one settled critic turn of its commissioned worker (the session's actor), by turn ID.
CREATE FUNCTION v2.telegram_planning_critic_observation(target_turn text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  found jsonb;
BEGIN
  IF NOT pg_has_role(session_user, 'v2_critique_writer', 'MEMBER') THEN
    RAISE EXCEPTION 'telegram_planning_critic_observation_attester_only' USING ERRCODE = '42501';
  END IF;
  SELECT jsonb_build_object('sessionId', c.session_id, 'envelope', st.observation, 'receiptDigest', r.envelope_digest,
      'settlement', l.body, 'invocationId', st.invocation_id)
    INTO found
    FROM v2.telegram_planning_starts st
    JOIN v2.telegram_planning_turns t ON (t.scope_id, t.turn_id) = (st.scope_id, st.turn_id)
    JOIN v2.telegram_planning_cli_sessions c ON (c.scope_id, c.turn_id, c.invocation_id, c.lease_id)
      = (st.scope_id, st.turn_id, st.invocation_id, st.lease_id) AND c.launched_at IS NOT NULL
    JOIN v2.telegram_planning_receipts r ON (r.scope_id, r.turn_id) = (st.scope_id, st.turn_id)
    JOIN v2.usage_ledger l ON (l.scope_id, l.invocation_id, l.kind) = (st.scope_id, st.invocation_id, 'settlement')
    WHERE st.scope_id = v2.selected_scope() AND st.turn_id = target_turn
      AND (st.actor_id::text, st.principal_id::text) = (v2.setting('actor'), v2.setting('principal'))
      AND t.role = 'challenger' AND t.body#>>'{invocation,route}' = 'claude_cli'
      AND st.reconciliation IS NULL AND st.observation IS NOT NULL
      AND st.observation->>'digest' = r.envelope_digest::text;
  RETURN found;
END $$;
ALTER FUNCTION v2.telegram_planning_critic_observation(text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_critic_observation(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_critic_observation(text) TO v2_app;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
