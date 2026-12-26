-- TGP-P1b (#574, tgp1b-3c.md Q2, tgp1b-3c-review.md Q4): a lost response keeps its settlement (`lost_response`, cost
-- unknown); once the verifier holds authenticated billing evidence for the bound generation, one idempotent adjustment
-- is appended that links the settlement's record ID and the billing revision. The original settlement is never changed.
-- * One adjustment per lost settlement (record ID derived from the settlement's): the same evidence replays the stored
--   row; any other amount, period, source or revision conflicts, so a later revision can never be counted twice.
-- * The adjustment's invocation is the settlement's own; the billing evidence must name the generation bound to this
--   turn, invocation and lease, and its reference is checked null-safe (0121).
-- * The reconciler's work queue for the selected scope: dispatched starts past their lease with a bound generation and
--   no reconciliation (read the generation back, record the stop proof, reconcile), and lost settlements with a bound
--   generation and no adjustment (read the bill back, adjust).

GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE POLICY telegram_planning_usage_adjust ON v2.usage_ledger FOR INSERT TO v2_policy
  WITH CHECK (scope_id = v2.selected_scope() AND kind = 'adjustment');
CREATE POLICY telegram_planning_adjustment_read ON v2.usage_ledger FOR SELECT TO v2_policy
  USING (scope_id = v2.selected_scope() AND kind = 'adjustment');

CREATE FUNCTION v2.adjust_claimed_lost_settlement(target_turn text, billing jsonb) RETURNS jsonb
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
        AND r.provider_request_id::text = billing->>'providerRequestId') THEN
    RAISE EXCEPTION 'telegram_planning_billing_invalid' USING ERRCODE = '22023';
  END IF;
  record_key := 'tgp-lost-adjustment-' || v2.g5_canonical_digest(jsonb_build_array('tgp-lost-adjustment-v1', charge_id));
  rec := jsonb_build_object('version', 1, 'kind', 'adjustment', 'invocation', charge->'invocation', 'recordId', record_key,
    'recordedAt', v2.iso_instant(clock_timestamp()), 'adjustsRecordId', charge_id,
    'reconciliationId', st.reconciliation->>'proofId', 'sourceId', billing#>>'{evidence,evidenceId}',
    'sourceVersion', 'openrouter-generation-v1', 'billingPeriod', billing->>'billingPeriod', 'direction', 'debit',
    'amount', billing->>'amount', 'currency', 'USD', 'revision', billing#>'{evidence,revision}');
  SELECT l.body INTO saved FROM v2.usage_ledger l WHERE (l.scope_id, l.invocation_id, l.kind) = (s, st.invocation_id, 'adjustment')
    AND l.body->>'recordId' = record_key;
  IF saved IS NOT NULL THEN
    IF (saved - 'recordedAt') = (rec - 'recordedAt') THEN RETURN saved; END IF;
    RAISE EXCEPTION 'telegram_planning_adjustment_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.usage_ledger (scope_id, invocation_id, account_id, record_id, kind, provider_request_id, goal_id, plan_id, task_id,
      adjusts_id, body)
    VALUES (s, st.invocation_id, u.account_id, record_key, 'adjustment', NULL, NULL, NULL, NULL, charge_id, rec);
  RETURN rec;
END $$;
ALTER FUNCTION v2.adjust_claimed_lost_settlement(text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.adjust_claimed_lost_settlement(text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.adjust_claimed_lost_settlement(text,jsonb) TO v2_planner_verifier;

CREATE FUNCTION v2.claimed_reconcile_queue() RETURNS jsonb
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
        AND NOT EXISTS (SELECT 1 FROM v2.usage_ledger l WHERE (l.scope_id, l.invocation_id, l.kind) = (st.scope_id, st.invocation_id, 'adjustment'))
        THEN 'adjust' END AS step) q
  WHERE st.scope_id = v2.selected_scope() AND q.step IS NOT NULL AND t.body#>>'{invocation,route}' = 'api'
$$;
ALTER FUNCTION v2.claimed_reconcile_queue() OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.claimed_reconcile_queue() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_reconcile_queue() TO v2_planner_verifier;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
