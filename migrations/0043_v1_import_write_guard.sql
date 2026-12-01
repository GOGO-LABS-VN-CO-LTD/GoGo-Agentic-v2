REVOKE INSERT, UPDATE, UPDATE (receipt) ON v2.v1_import_history FROM v2_app;
DROP POLICY v1_import_history_insert ON v2.v1_import_history;
DROP POLICY v1_import_history_update ON v2.v1_import_history;

-- Custody belongs to the migration owner. Provision pins from a separately approved manifest inventory.
CREATE TABLE v2.v1_import_manifest_pins (
  manifest_digest v2.digest PRIMARY KEY,
  goal_row_bytes text NOT NULL,
  goal_body_bytes text NOT NULL
);
ALTER TABLE v2.v1_import_manifest_pins ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.v1_import_manifest_pins FORCE ROW LEVEL SECURITY;
CREATE POLICY v1_import_pin_custody ON v2.v1_import_manifest_pins TO v2_owner USING (true) WITH CHECK (true);

CREATE POLICY v1_import_receipt_read ON v2.v1_import_history FOR SELECT TO v2_owner
  USING (v2.v1_import_owner(scope_id, goal_id));
CREATE POLICY v1_import_receipt_insert ON v2.v1_import_history FOR INSERT TO v2_owner
  WITH CHECK (v2.v1_import_owner(scope_id, goal_id));
CREATE POLICY v1_import_receipt_update ON v2.v1_import_history FOR UPDATE TO v2_owner
  USING (v2.v1_import_owner(scope_id, goal_id))
  WITH CHECK (v2.v1_import_owner(scope_id, goal_id));

CREATE POLICY v1_import_head_read ON v2.goal_heads FOR SELECT TO v2_owner
  USING (v2.v1_import_owner(scope_id, goal_id));
CREATE POLICY v1_import_head_lock ON v2.goal_heads FOR UPDATE TO v2_owner
  USING (v2.v1_import_owner(scope_id, goal_id)) WITH CHECK (false);

CREATE OR REPLACE FUNCTION v2.guard_v1_import_receipt() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF jsonb_typeof(NEW.receipt) <> 'object'
      OR (NEW.receipt->>'disposition' IN ('eligible', 'history_only')) IS NOT TRUE
      OR NEW.receipt - 'disposition' IS DISTINCT FROM OLD.receipt - 'disposition'
      OR (NEW.receipt->'disposition' IS DISTINCT FROM OLD.receipt->'disposition'
          AND ((OLD.receipt->>'disposition', NEW.receipt->>'disposition') = ('eligible', 'history_only')) IS NOT TRUE) THEN
    RAISE EXCEPTION 'v1_import_receipt_immutable' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION v2.v1_import_digest(bytes text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT encode(sha256(convert_to(bytes, 'UTF8')), 'hex')
$$;

CREATE FUNCTION v2.write_v1_import_receipt(target_scope text, target_goal v2.id, target_plan v2.id,
  manifest_bytes text, record_bytes text[], legacy_manifest_canonical text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  pin v2.v1_import_manifest_pins%ROWTYPE;
  manifest jsonb;
  expected jsonb;
  source_binding jsonb;
  target_binding jsonb;
  source_goal text;
  archived_goal jsonb;
  archived_plan jsonb;
  archived_approval jsonb;
  plan_bytes text;
  legacy_manifest_bytes text;
  legacy_manifest jsonb;
  plan_identity jsonb;
  runtime_version jsonb;
  history jsonb;
  history_order jsonb;
  ordered boolean;
  actual_records jsonb;
  live record;
  receipt_body jsonb;
  disposition text := 'history_only';
BEGIN
  -- Hold the same recovery fence as the broker, including for direct function calls.
  IF v2.lock_open_gate(v2.setting('watermark'), v2.setting('head')) IS NOT TRUE
      OR v2.v1_import_owner(target_scope, target_goal) IS NOT TRUE THEN
    RAISE EXCEPTION 'goal_owner_required' USING ERRCODE = '42501';
  END IF;

  -- Hash the canonical bytes directly. JSONB does not implement the V1 JavaScript serializer.
  SELECT * INTO pin FROM v2.v1_import_manifest_pins
  WHERE manifest_digest = v2.v1_import_digest(manifest_bytes) FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'v1_import_manifest_mismatch' USING ERRCODE = '23514';
  END IF;
  manifest := manifest_bytes::jsonb;
  expected := manifest->'expected';
  source_binding := manifest#>'{mapping,source}';
  target_binding := manifest#>'{mapping,target}';
  source_goal := source_binding->>'goalId';

  IF v2.v1_import_digest(pin.goal_row_bytes) IS DISTINCT FROM expected->>'targetGoalRowDigest'
      OR v2.v1_import_digest(pin.goal_body_bytes) IS DISTINCT FROM expected->>'targetGoalDigest'
      OR (pin.goal_row_bytes::jsonb->'body') IS DISTINCT FROM pin.goal_body_bytes::jsonb THEN
    RAISE EXCEPTION 'v1_import_manifest_mismatch' USING ERRCODE = '23514';
  END IF;

  IF (target_scope, target_goal::text, target_plan::text) IS DISTINCT FROM
     (target_binding->>'scopeId', target_binding->>'goalId', target_binding->>'planId') THEN
    RAISE EXCEPTION 'v1_import_scope_mismatch' USING ERRCODE = '42501';
  END IF;

  IF (array_ndims(record_bytes) = 1 AND array_lower(record_bytes, 1) = 1 AND cardinality(record_bytes) >= 3)
      IS NOT TRUE THEN
    RAISE EXCEPTION 'v1_import_source_set_mismatch' USING ERRCODE = '23514';
  END IF;
  archived_goal := record_bytes[1]::jsonb;
  archived_plan := record_bytes[2]::jsonb;
  archived_approval := record_bytes[3]::jsonb;
  plan_bytes := archived_plan->>'plan';
  legacy_manifest_bytes := archived_approval->>'manifest';
  legacy_manifest := legacy_manifest_bytes::jsonb;
  plan_identity := plan_bytes::jsonb;
  runtime_version := COALESCE(legacy_manifest->'runtimeDigestVersion', '1'::jsonb);

  WITH records AS (
    SELECT ord, v2.v1_import_digest(bytes) AS digest, bytes::jsonb AS data
    FROM unnest(record_bytes) WITH ORDINALITY AS entries(bytes, ord)
  ), events AS (
    SELECT *, lag((data->>'seq')::bigint, 1, 0) OVER (ORDER BY ord) AS previous_sequence
    FROM records WHERE ord > 3
  )
  SELECT
    (SELECT jsonb_agg(jsonb_build_object('table', (ARRAY['goals','goal_plan_revisions','scope_approvals','events'])[least(ord,4)],
      'key', CASE ord WHEN 1 THEN data->>'id'
        WHEN 2 THEN (data->>'goal_id') || '/' || (data->>'revision')
        WHEN 3 THEN data->>'goal_id' ELSE data->>'seq' END, 'digest', digest) ORDER BY ord) FROM records),
    COALESCE(jsonb_agg(data ORDER BY ord), '[]'::jsonb),
    COALESCE(jsonb_agg(data->'seq' ORDER BY ord), '[]'::jsonb),
    COALESCE(bool_and(((data->>'goal_id') = source_goal AND (data->>'seq')::bigint > previous_sequence) IS TRUE), true)
  INTO actual_records, history, history_order, ordered FROM events;

  IF (manifest->'version' = '1'::jsonb
      AND actual_records = expected->'records' AND ordered AND history_order = expected->'historyOrder'
      AND expected->'counts' = jsonb_build_object('goals', 1, 'goal_plan_revisions', 1, 'scope_approvals', 1,
        'events', jsonb_array_length(history))
      AND archived_goal->>'id' = source_goal AND archived_plan->>'goal_id' = source_goal
      AND plan_identity->>'goalId' = source_goal AND plan_identity->>'id' = source_binding->>'planId'
      AND archived_goal->'revision' = source_binding->'revision'
      AND archived_plan->'revision' = source_binding->'revision'
      AND plan_identity->'revision' = source_binding->'revision'
      AND archived_goal->>'plan' = plan_bytes AND archived_approval->>'goal_id' = source_goal
      AND archived_approval->>'owner' = source_binding->>'actorId'
      AND archived_approval->>'owner' = expected->>'legacyActorId'
      AND archived_approval->>'at' = expected->>'decidedAt'
      AND archived_approval->>'approval_digest' = expected->>'legacyApprovalDigest'
      AND v2.v1_import_digest(plan_bytes) = expected->>'legacyPlanBytesDigest'
      AND v2.v1_import_digest(legacy_manifest_bytes) = expected->>'legacyManifestBytesDigest'
      AND legacy_manifest = legacy_manifest_canonical::jsonb AND runtime_version IN ('1'::jsonb, '2'::jsonb)
      AND legacy_manifest->>'runtimeContentDigest' ~ '^[0-9a-f]{64}$'
      AND legacy_manifest->>'runtimeSource' ~ '^(ssm$|file:/)'
      AND jsonb_typeof(legacy_manifest->'repositories') = 'object'
      AND v2.v1_import_digest(format('{"manifestDigest":"%s","planDigest":"%s"}',
        v2.v1_import_digest(legacy_manifest_canonical), v2.v1_import_digest(plan_bytes))) = expected->>'legacyApprovalDigest'
    ) IS NOT TRUE THEN
    RAISE EXCEPTION 'v1_import_source_set_mismatch' USING ERRCODE = '23514';
  END IF;

  SELECT h.plan_id, h.scope_epoch, to_jsonb(g) AS goal_row, g.body AS goal_body,
    p.revision, p.digest, p.body AS plan_body, p.canonical_bytes
  INTO live FROM v2.goal_heads h JOIN v2.goals g USING (scope_id, goal_id)
  JOIN v2.plan_versions p USING (scope_id, goal_id)
  WHERE (h.scope_id, h.goal_id, p.plan_id) = (target_scope, target_goal, target_plan)
  FOR UPDATE OF h;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'plan_unavailable' USING ERRCODE = '23514';
  END IF;
  IF live.plan_body IS DISTINCT FROM live.canonical_bytes::jsonb
      OR v2.v1_import_digest(live.canonical_bytes) IS DISTINCT FROM live.digest THEN
    RAISE EXCEPTION 'plan_digest_mismatch' USING ERRCODE = '23514';
  END IF;
  IF live.plan_id = target_plan AND live.scope_epoch = (target_binding->>'scopeEpoch')::bigint
      AND live.revision = (target_binding->>'revision')::bigint
      AND live.goal_body->'owner' = target_binding->'owner' AND live.plan_body->'risk' = target_binding->'risk'
      AND v2.setting('environment') = live.goal_body->>'environmentId'
      AND v2.setting('environment') = target_binding->>'environmentId'
      AND v2.setting('policy') = target_binding->>'policyDigest'
      AND live.goal_row = pin.goal_row_bytes::jsonb AND live.goal_body = pin.goal_body_bytes::jsonb
      AND live.digest = expected->>'targetPlanDigest' THEN
    disposition := 'eligible';
  END IF;

  receipt_body := (expected - ARRAY['historyOrder','disposition','mismatchedDisposition'])
    || jsonb_build_object('copiedStateManifestDigest', manifest->'copiedStateManifestDigest',
      'source', source_binding, 'target', target_binding, 'history', history, 'disposition', disposition,
      'approval', jsonb_build_object('version', 1, 'canonicalizationVersion', 1, 'runtimeDigestVersion', runtime_version,
        'legacyApprovalDigest', expected->'legacyApprovalDigest', 'legacyActorId', expected->'legacyActorId',
        'decidedAt', expected->'decidedAt', 'findingHistory', '[]'::jsonb,
        'planBytesBase64', replace(encode(convert_to(plan_bytes, 'UTF8'), 'base64'), chr(10), ''),
        'manifestBytesBase64', replace(encode(convert_to(legacy_manifest_bytes, 'UTF8'), 'base64'), chr(10), '')));

  INSERT INTO v2.v1_import_history AS saved (scope_id, goal_id, plan_id, watermark, source_goal_id, receipt)
    VALUES (target_scope, target_goal, target_plan, manifest->>'watermark', source_goal, receipt_body)
    ON CONFLICT (scope_id, goal_id, plan_id, watermark, source_goal_id) DO UPDATE
    SET receipt = CASE WHEN saved.receipt->>'disposition' = 'history_only' THEN saved.receipt ELSE EXCLUDED.receipt END
    WHERE saved.receipt - 'disposition' = EXCLUDED.receipt - 'disposition'
    RETURNING saved.receipt->>'disposition' INTO disposition;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'v1_import_receipt_conflict' USING ERRCODE = '23514';
  END IF;
  RETURN disposition;
END
$$;

REVOKE ALL ON FUNCTION v2.write_v1_import_receipt(text,v2.id,v2.id,text,text[],text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.write_v1_import_receipt(text,v2.id,v2.id,text,text[],text) TO v2_app;
