-- Keep raised alerts deliverable across process restarts and recovery. Reservations and starts are durable.
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER TABLE v2.telegram_planning_hold_alerts ADD COLUMN acknowledged_at timestamptz;
GRANT UPDATE (acknowledged_at) ON v2.telegram_planning_hold_alerts TO v2_policy;

CREATE FUNCTION v2.pending_claimed_hold_alerts() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE((SELECT jsonb_agg(jsonb_build_object('turnId', st.turn_id, 'invocationId', st.invocation_id, 'leaseId', st.lease_id,
      'billingAccountId', h.account_id, 'microsHeld', g.micros, 'startedAt', v2.iso_instant(st.started_at),
      'raisedAt', v2.iso_instant(h.raised_at),
      'ageMs', floor(GREATEST(0, extract(epoch FROM (clock_timestamp() - st.started_at)) * 1000))::bigint) ORDER BY st.turn_id)
    FROM v2.telegram_planning_starts st
    JOIN v2.telegram_planning_hold_alerts h ON (h.scope_id, h.turn_id, h.lease_id) = (st.scope_id, st.turn_id, st.lease_id)
    JOIN v2.g3_reservations g ON (g.scope_id, g.invocation_id) = (st.scope_id, st.invocation_id)
    WHERE h.scope_id = v2.selected_scope() AND h.acknowledged_at IS NULL), '[]'::jsonb)
$$;
CREATE FUNCTION v2.ack_claimed_hold_alert(target_turn text, alert_id text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  UPDATE v2.telegram_planning_hold_alerts h SET acknowledged_at = COALESCE(h.acknowledged_at, clock_timestamp())
    WHERE h.scope_id = v2.selected_scope() AND h.turn_id = target_turn
      AND v2.g5_canonical_digest(jsonb_build_array('tgp-hold-alert-v1', h.turn_id, h.lease_id)) = alert_id;
  RETURN FOUND;
END $$;
ALTER FUNCTION v2.pending_claimed_hold_alerts() OWNER TO v2_policy;
ALTER FUNCTION v2.ack_claimed_hold_alert(text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.pending_claimed_hold_alerts(), v2.ack_claimed_hold_alert(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.pending_claimed_hold_alerts(), v2.ack_claimed_hold_alert(text,text) TO v2_planner_verifier;

-- Preserve all proof fields and the original primary key. Only the active proof occupies the turn slot.
ALTER TABLE v2.telegram_planning_stop_proofs ADD COLUMN superseded_by v2.id,
  DROP CONSTRAINT telegram_planning_stop_proofs_scope_id_turn_id_key;
CREATE UNIQUE INDEX telegram_planning_active_stop_proof ON v2.telegram_planning_stop_proofs(scope_id, turn_id)
  WHERE superseded_by IS NULL;
GRANT UPDATE (superseded_by) ON v2.telegram_planning_stop_proofs TO v2_policy;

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
  SELECT * INTO saved FROM v2.telegram_planning_stop_proofs x WHERE x.superseded_by IS NULL AND (x.scope_id, x.turn_id) = (s, target_turn);
  IF FOUND THEN
    IF (saved.proof_id::text, saved.launcher_manifest_id::text, saved.provider_request_id::text, saved.terminal_state, saved.evidence)
        IS NOT DISTINCT FROM (proof, launcher, provider_request, terminal, evidence_ref) THEN RETURN true; END IF;
    IF terminal = 'provider_terminal' AND saved.terminal_state = terminal AND st.reconciliation IS NULL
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

CREATE OR REPLACE FUNCTION v2.adjust_claimed_lost_settlement(target_turn text, billing jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  u v2.usage_reservations;
  charge jsonb;
  charge_id text;
  saved jsonb;
  rec jsonb;
  record_key text;
  total numeric;
  latest_revision bigint;
  delta numeric;
BEGIN
  -- Same lock order as settle_claimed_turn: the start, then the budget.
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn) FOR UPDATE;
  IF NOT FOUND OR st.reconciliation IS NULL THEN RETURN NULL; END IF;
  SELECT * INTO u FROM v2.usage_reservations x WHERE (x.scope_id, x.invocation_id) = (s, st.invocation_id);
  PERFORM v2.lock_budget(u.account_id, s, u.goal_id);
  -- v2_policy reads body (0046 column grant); record_id equals body->>'recordId' (0003 CHECK).
  SELECT l.body INTO charge FROM v2.usage_ledger l WHERE (l.scope_id, l.invocation_id, l.kind) = (s, st.invocation_id, 'settlement');
  IF charge IS NULL OR charge->>'outcome' IS DISTINCT FROM 'lost_response' OR charge#>>'{cost,kind}' IS DISTINCT FROM 'unknown' THEN
    RETURN NULL;
  END IF;
  charge_id := charge->>'recordId';
  IF NOT COALESCE(jsonb_typeof(billing) = 'object'
      AND (SELECT count(*) FROM jsonb_object_keys(billing)) = 4
      AND jsonb_typeof(billing->'providerRequestId') = 'string'
      AND jsonb_typeof(billing->'amount') = 'string' AND length(billing->>'amount') <= 48
      AND (billing->>'amount') ~ '^(0|[1-9][0-9]*)(\.[0-9]+)?$'
      AND jsonb_typeof(billing->'billingPeriod') = 'string' AND (billing->>'billingPeriod') ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'
      AND v2.claimed_evidence_valid(billing->'evidence'), false) THEN
    RAISE EXCEPTION 'telegram_planning_billing_invalid' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_planning_provider_requests r
      WHERE (r.scope_id, r.turn_id, r.invocation_id, r.lease_id) = (s, target_turn, st.invocation_id, st.lease_id)
        AND r.provider_request_id::text = billing->>'providerRequestId'
        AND r.provider_request_id::text = billing#>>'{evidence,evidenceId}') THEN
    RAISE EXCEPTION 'telegram_planning_billing_invalid' USING ERRCODE = '22023';
  END IF;
  -- Include 0122 rows in the balance. Their missing digest cannot authenticate a same-revision replay.
  SELECT l.body INTO saved FROM v2.usage_ledger l
    WHERE (l.scope_id, l.invocation_id, l.kind) = (s, st.invocation_id, 'adjustment')
      AND l.body->>'adjustsRecordId' = charge_id AND l.body->'revision' = billing#>'{evidence,revision}';
  IF FOUND THEN
    IF saved->>'sourceId' = billing->>'providerRequestId' AND saved->>'billingPeriod' = billing->>'billingPeriod'
        AND saved->>'evidenceDigest' = billing#>>'{evidence,digest}' AND saved->>'billedAmount' = billing->>'amount' THEN
      RETURN saved;
    END IF;
    RAISE EXCEPTION 'telegram_planning_adjustment_conflict' USING ERRCODE = '23505';
  END IF;
  SELECT coalesce(sum(CASE l.body->>'direction' WHEN 'debit' THEN 1 ELSE -1 END * (l.body->>'amount')::numeric), 0),
      max((l.body->>'revision')::bigint) INTO total, latest_revision FROM v2.usage_ledger l
    WHERE (l.scope_id, l.invocation_id, l.kind) = (s, st.invocation_id, 'adjustment') AND l.body->>'adjustsRecordId' = charge_id;
  -- An older snapshot arriving out of order is audited but cannot reverse a newer bill.
  delta := CASE WHEN (billing#>>'{evidence,revision}')::bigint < latest_revision THEN 0 ELSE (billing->>'amount')::numeric - total END;
  record_key := 'tgp-lost-adjustment-' || v2.g5_canonical_digest(jsonb_build_array('tgp-lost-adjustment-v2', charge_id, billing#>'{evidence,revision}'));
  rec := jsonb_build_object('version', 1, 'kind', 'adjustment', 'invocation', charge->'invocation', 'recordId', record_key,
    'recordedAt', v2.iso_instant(clock_timestamp()), 'adjustsRecordId', charge_id,
    'reconciliationId', st.reconciliation->>'proofId', 'sourceId', billing#>>'{evidence,evidenceId}',
    'sourceVersion', 'openrouter-generation-v1', 'billingPeriod', billing->>'billingPeriod', 'direction', CASE WHEN delta < 0 THEN 'credit' ELSE 'debit' END,
    'amount', trim_scale(abs(delta))::text, 'billedAmount', billing->>'amount', 'evidenceDigest', billing#>>'{evidence,digest}', 'currency', 'USD', 'revision', billing#>'{evidence,revision}');
  INSERT INTO v2.usage_ledger (scope_id, invocation_id, account_id, record_id, kind, provider_request_id, goal_id, plan_id, task_id,
      adjusts_id, body)
    VALUES (s, st.invocation_id, u.account_id, record_key, 'adjustment', NULL, NULL, NULL, NULL, charge_id, rec);
  RETURN rec;
END $$;

CREATE OR REPLACE FUNCTION v2.claimed_reconcile_queue() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE(jsonb_agg(jsonb_build_object('step', q.step, 'turnId', st.turn_id, 'invocationId', st.invocation_id,
      'leaseId', st.lease_id, 'providerRequestId', r.provider_request_id, 'launcherManifestId', t.tool_manifest_id,
      'startedAt', v2.iso_instant(st.started_at)) ORDER BY q.step DESC, st.turn_id), '[]'::jsonb)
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
$$;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
