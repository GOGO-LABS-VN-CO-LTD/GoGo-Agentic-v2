-- TGP-P1b slice B §2 (#574, tgp1b-sliceb-design.md): the authoritative facts of a claimed attempt's plan bindings,
-- read for its own worker before any plan row exists. One definer, no write:
-- * budget: the live route window binding joined to its open G3 window, in agreement with the signed budget. Calls
--   consumed, reservations and spend are excluded, so settling an authorized critic never moves the candidate's digest.
-- * launchers: both pinned launchers as registered and enabled now (identity, version, digest, destination), equal to
--   the signed pins.
-- NULL when the attempt is not the caller's, or any fact disagrees; the caller denies. The caller holds the attempt's
-- shared fence keys (0126 `telegram_planning_share_fence` order) and requires the attempt fence live itself.

GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE FUNCTION v2.telegram_planning_binding_facts(target_attempt text, target_plan text, target_grant text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  a v2.telegram_planning_attempts;
  claims jsonb;
  budget jsonb;
  bound v2.telegram_planning_route_windows;
  w v2.reasoning_windows;
  pin jsonb;
  slot text;
  registered jsonb := '{}'::jsonb;
  t v2.tool_manifests;
BEGIN
  a := v2.telegram_planning_own_attempt(target_attempt, target_plan, target_grant);
  IF a.attempt_id IS NULL THEN RETURN NULL; END IF;
  SELECT m.body->'claims' INTO claims FROM v2.telegram_planning_manifests m
    WHERE (m.environment_id, m.route_id, m.revision, m.manifest_digest, m.scope_id)
      = (a.environment_id, a.route_id, a.manifest_revision, a.manifest_digest, a.scope_id);
  budget := claims->'budget';
  IF budget IS NULL THEN RETURN NULL; END IF;
  SELECT * INTO bound FROM v2.telegram_planning_route_windows b
    WHERE (b.scope_id, b.window_id) = (a.scope_id, budget->>'windowId');
  IF NOT FOUND OR (bound.environment_id::text, bound.route_id::text, bound.account_id::text, bound.cost_center_id::text)
      IS DISTINCT FROM (a.environment_id::text, a.route_id::text, budget->>'billingAccountId', budget->>'costCenterId') THEN
    RETURN NULL;
  END IF;
  SELECT * INTO w FROM v2.reasoning_windows x
    WHERE (x.scope_id, x.window_id) = (a.scope_id, bound.window_id) AND x.lane = 'g3'
      AND x.starts_at <= clock_timestamp() AND clock_timestamp() < x.ends_at;
  IF NOT FOUND THEN RETURN NULL; END IF;
  FOREACH slot IN ARRAY ARRAY['synthesis', 'challenger'] LOOP
    pin := claims#>ARRAY['providerGrantPolicy', 'launchers', slot];
    SELECT t0.* INTO t FROM v2.tool_manifests t0 JOIN v2.tool_enablement e USING (scope_id, manifest_id, manifest_version)
      WHERE (t0.scope_id, t0.manifest_id, t0.manifest_version) = (a.scope_id, pin->>'manifestId', pin->>'manifestVersion')
        AND e.enabled AND t0.digest = pin->>'manifestHash' AND t0.body->>'destination' = pin->>'destination';
    IF NOT FOUND THEN RETURN NULL; END IF;
    registered := registered || jsonb_build_object(slot, jsonb_build_object('manifestId', t.manifest_id,
      'manifestVersion', t.manifest_version, 'manifestHash', t.digest, 'destination', t.body->>'destination'));
  END LOOP;
  RETURN jsonb_build_object(
    'budget', jsonb_build_object('scopeId', a.scope_id, 'environmentId', a.environment_id, 'routeId', a.route_id,
      'windowId', bound.window_id, 'billingAccountId', bound.account_id, 'costCenterId', bound.cost_center_id, 'lane', w.lane,
      'startsAt', to_char(w.starts_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'endsAt', to_char(w.ends_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'maxCalls', w.max_calls, 'signedCapMicros', (budget->>'capMicros')::bigint,
      'provisionedCapMicros', w.openrouter_cap_micros),
    'launchers', registered);
END $$;
ALTER FUNCTION v2.telegram_planning_binding_facts(text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_binding_facts(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_binding_facts(text,text,text) TO v2_app;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
