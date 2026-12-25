-- TGP-P1b 2a (#574, tgp1b-producer.md §2a): the planning claim mints the attempt's whole grant set in its one
-- transaction. Beside the 0114 `plan.publish` grant: the caller grants the registry checks for `effect.preplan_read` on
-- both pinned launchers and for `evidence.read`/`evidence.export` on the signed Brain, and the launchers' business
-- grants that `approvedAction.grant` carries. Caller grants and business grants are separate proofs with separate
-- purposes; one is never copied into the other. Every row is a direct root (revision 1, epoch 0, no delegation), its ID
-- derived in PostgreSQL from (attempt, binding, resource) with its own domain. A replay returns the same set only while
-- every row is present, unchanged, unexpired and unrevoked; it never remints. 0114's applied bytes stay untouched: the
-- two definers are replaced here.

-- Binding -> (resource kind, action, purpose, exportAllowed, business). Business grants carry the launcher's registered
-- capability ID; caller grants carry their own grant ID.
CREATE FUNCTION v2.telegram_planning_grant_shape(binding text,
  OUT resource_kind text, OUT action text, OUT purpose text, OUT export_allowed boolean, OUT business boolean)
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT x.k, x.a, x.p, x.e, x.b FROM (VALUES
    ('publish', 'plan', 'publish', 'planning', false, false),
    ('caller_preplan_synthesis', 'tool', 'read', 'reason', true, false),
    ('caller_preplan_challenger', 'tool', 'read', 'reason', true, false),
    ('caller_evidence_read', 'brain', 'read', 'reason', false, false),
    ('caller_evidence_export', 'brain', 'export', 'verify', true, false),
    ('business_synthesis', 'tool', 'read', 'reasoning-launch', true, true),
    ('business_challenger', 'tool', 'read', 'reasoning-launch', false, true)
  ) AS x(binding, k, a, p, e, b) WHERE x.binding = $1
$$;
REVOKE ALL ON FUNCTION v2.telegram_planning_grant_shape(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_grant_shape(text) TO v2_policy;

-- The exact resource of a binding under the signed claims: the attempt's plan, a pinned launcher, or the signed Brain.
CREATE FUNCTION v2.telegram_planning_grant_resource(binding text, claims jsonb, plan_key text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE binding
    WHEN 'publish' THEN plan_key
    WHEN 'caller_preplan_synthesis' THEN claims#>>'{providerGrantPolicy,launchers,synthesis,manifestId}'
    WHEN 'business_synthesis' THEN claims#>>'{providerGrantPolicy,launchers,synthesis,manifestId}'
    WHEN 'caller_preplan_challenger' THEN claims#>>'{providerGrantPolicy,launchers,challenger,manifestId}'
    WHEN 'business_challenger' THEN claims#>>'{providerGrantPolicy,launchers,challenger,manifestId}'
    WHEN 'caller_evidence_read' THEN claims#>>'{providerGrantPolicy,brainId}'
    WHEN 'caller_evidence_export' THEN claims#>>'{providerGrantPolicy,brainId}'
  END
$$;
REVOKE ALL ON FUNCTION v2.telegram_planning_grant_resource(text,jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_grant_resource(text,jsonb,text) TO v2_policy;

ALTER TABLE v2.telegram_planning_attempts ADD CONSTRAINT telegram_planning_attempts_scope_attempt UNIQUE (scope_id, attempt_id);

CREATE TABLE v2.telegram_planning_attempt_grants (
  scope_id text NOT NULL,
  attempt_id v2.id NOT NULL,
  binding text NOT NULL CHECK (binding IN ('publish', 'caller_preplan_synthesis', 'caller_preplan_challenger',
    'caller_evidence_read', 'caller_evidence_export', 'business_synthesis', 'business_challenger')),
  resource_kind text NOT NULL,
  resource_id v2.id NOT NULL,
  grant_id v2.id NOT NULL,
  revision v2.counter NOT NULL CHECK (revision = 1),
  revoke_epoch v2.counter NOT NULL CHECK (revoke_epoch = 0),
  capability_digest v2.digest NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (scope_id, attempt_id, binding),
  UNIQUE (scope_id, grant_id),
  FOREIGN KEY (scope_id, attempt_id) REFERENCES v2.telegram_planning_attempts (scope_id, attempt_id),
  FOREIGN KEY (scope_id, grant_id, revision, revoke_epoch) REFERENCES v2.grants (scope_id, grant_id, revision, revoke_epoch)
    DEFERRABLE INITIALLY DEFERRED,
  CHECK (resource_kind = (v2.telegram_planning_grant_shape(binding)).resource_kind),
  CHECK (CASE WHEN binding = 'publish' THEN grant_id ~ '^tgp-publish-[0-9a-f]{64}$' ELSE grant_id ~ '^tgp-grant-[0-9a-f]{64}$' END),
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '3600 seconds')
);
ALTER TABLE v2.telegram_planning_attempt_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_attempt_grants FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.telegram_planning_attempt_grants FROM PUBLIC;
GRANT SELECT, INSERT ON v2.telegram_planning_attempt_grants TO v2_policy;
-- Read by scope, like the attempts: the live definer runs under `reason`/`verify`, where the planning actor is false.
CREATE POLICY telegram_planning_attempt_grant_policy_read ON v2.telegram_planning_attempt_grants FOR SELECT TO v2_policy
  USING (scope_id = v2.selected_scope());
CREATE POLICY telegram_planning_attempt_grant_claim ON v2.telegram_planning_attempt_grants FOR INSERT TO v2_policy
  WITH CHECK (v2.telegram_planning_actor(scope_id) AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a
    WHERE (a.scope_id, a.attempt_id, a.issued_at) = (telegram_planning_attempt_grants.scope_id, telegram_planning_attempt_grants.attempt_id,
        telegram_planning_attempt_grants.issued_at)
      AND (a.worker_actor, a.worker_principal) = (v2.setting('actor'), v2.setting('principal'))));
-- The worker reads its own attempts' bindings; nobody has DML on them.
GRANT SELECT ON v2.telegram_planning_attempt_grants TO v2_app;
CREATE POLICY telegram_planning_attempt_grant_worker_read ON v2.telegram_planning_attempt_grants FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a
    WHERE (a.scope_id, a.attempt_id) = (telegram_planning_attempt_grants.scope_id, telegram_planning_attempt_grants.attempt_id)
      AND (a.worker_actor, a.worker_principal) = (v2.setting('actor'), v2.setting('principal'))));

-- The provider grants: exact binding row, both signed subjects, shape, resource, capability bytes, TTL (binding CHECK)
-- and the deployment policy, under the attempt's pinned manifest's provider policy version.
CREATE POLICY telegram_planning_provider_grant_append ON v2.grants FOR INSERT TO v2_policy
  WITH CHECK (grant_id ~ '^tgp-grant-[0-9a-f]{64}$' AND parent_id IS NULL AND NOT delegation_allowed
    AND v2.telegram_planning_actor(scope_id)
    AND (grantee_scope, grantee_actor, grantee_principal) = (scope_id, v2.setting('actor'), v2.setting('principal'))
    AND grantor_scope = scope_id AND issued_policy_digest = v2.setting('policy')
    AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempt_grants b
      JOIN v2.telegram_planning_attempts a USING (scope_id, attempt_id)
      JOIN v2.goals g ON (g.scope_id, g.goal_id) = (a.scope_id, a.goal_id)
      JOIN v2.telegram_planning_manifests m ON (m.environment_id, m.route_id, m.revision, m.manifest_digest)
        = (a.environment_id, a.route_id, a.manifest_revision, a.manifest_digest)
      CROSS JOIN LATERAL v2.telegram_planning_grant_shape(b.binding) sh
      WHERE (b.scope_id, b.grant_id, b.revision, b.revoke_epoch, b.resource_kind, b.resource_id, b.issued_at, b.expires_at)
          = (grants.scope_id, grants.grant_id, grants.revision, grants.revoke_epoch, grants.resource_kind, grants.resource_id,
            grants.issued_at, grants.expires_at)
        AND b.binding <> 'publish'
        AND (sh.action, sh.purpose, sh.export_allowed) = (grants.action, grants.purpose, grants.export_allowed)
        AND grants.capability_id = CASE WHEN sh.business THEN grants.resource_id ELSE grants.grant_id END
        AND b.resource_id = v2.telegram_planning_grant_resource(b.binding, m.body->'claims', a.plan_id)
        AND b.capability_digest = v2.g5_canonical_digest(grants.body->'capability')
        AND grants.policy_version = m.body#>>'{claims,providerGrantPolicy,policyVersion}'
        AND (g.owner_actor, g.owner_id) = (grants.grantor_actor, grants.grantor_principal)
        AND (a.worker_actor, a.worker_principal) = (grants.grantee_actor, grants.grantee_principal)));
CREATE POLICY telegram_planning_provider_epoch_append ON v2.grant_epochs FOR INSERT TO v2_policy
  WITH CHECK (grant_id ~ '^tgp-grant-[0-9a-f]{64}$' AND revision = 1 AND revoke_epoch = 0 AND v2.telegram_planning_actor(scope_id)
    AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempt_grants b WHERE (b.scope_id, b.grant_id) = (grant_epochs.scope_id, grant_epochs.grant_id)));

-- What the claim reads to check the pinned launchers and the signed window, by scope (definer only).
GRANT SELECT ON v2.tool_manifests, v2.tool_enablement, v2.reasoning_windows TO v2_policy;
CREATE POLICY telegram_planning_manifest_read ON v2.tool_manifests FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
CREATE POLICY telegram_planning_enablement_read ON v2.tool_enablement FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
CREATE POLICY telegram_planning_window_read ON v2.reasoning_windows FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());

-- The state of an attempt's grant set: 'live', or the parking code. Seven rows, each matching its stored grant tuple,
-- grantee and capability bytes; none expired; none revoked or moved to another epoch.
CREATE FUNCTION v2.telegram_planning_grant_set_state(a v2.telegram_planning_attempts) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF (SELECT count(*) FROM v2.telegram_planning_attempt_grants b JOIN v2.grants g USING (scope_id, grant_id, revision, revoke_epoch)
      WHERE (b.scope_id, b.attempt_id) = (a.scope_id, a.attempt_id)
        AND (g.grantee_actor, g.grantee_principal) = (a.worker_actor, a.worker_principal)
        AND (g.resource_kind, g.resource_id, g.issued_at, g.expires_at) = (b.resource_kind, b.resource_id, b.issued_at, b.expires_at)
        AND b.capability_digest = v2.g5_canonical_digest(g.body->'capability')
        AND (b.binding <> 'publish' OR (b.grant_id, b.resource_id) = (a.grant_id, a.plan_id))) <> 7 THEN
    RETURN 'grant_set_mismatch';
  END IF;
  IF EXISTS (SELECT 1 FROM v2.telegram_planning_attempt_grants b WHERE (b.scope_id, b.attempt_id) = (a.scope_id, a.attempt_id)
      AND b.expires_at <= clock_timestamp()) THEN
    RETURN 'grant_expired';
  END IF;
  IF EXISTS (SELECT 1 FROM v2.telegram_planning_attempt_grants b WHERE (b.scope_id, b.attempt_id) = (a.scope_id, a.attempt_id)
      AND (EXISTS (SELECT 1 FROM v2.denials d WHERE (d.scope_id, d.kind, d.target_id) = (b.scope_id, 'revoke_grant', b.grant_id))
        OR NOT EXISTS (SELECT 1 FROM v2.grant_epochs e WHERE (e.scope_id, e.grant_id, e.revision, e.revoke_epoch)
          = (b.scope_id, b.grant_id, b.revision, b.revoke_epoch)))) THEN
    RETURN 'grant_revoked';
  END IF;
  RETURN 'live';
END $$;
REVOKE ALL ON FUNCTION v2.telegram_planning_grant_set_state(v2.telegram_planning_attempts) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_grant_set_state(v2.telegram_planning_attempts) TO v2_policy;

-- The ordered pins of an attempt's grant set: the receipt's `grants` and the bytes of its `grantSetDigest`.
CREATE FUNCTION v2.telegram_planning_grant_pins(a v2.telegram_planning_attempts) RETURNS jsonb
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE(jsonb_agg(jsonb_build_object('binding', b.binding, 'grantId', b.grant_id, 'revision', b.revision,
      'revokeEpoch', b.revoke_epoch, 'resourceKind', b.resource_kind, 'resourceId', b.resource_id, 'capabilityDigest', b.capability_digest,
      'expiresAt', to_char(b.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY b.binding COLLATE "C"), '[]'::jsonb)
  FROM v2.telegram_planning_attempt_grants b WHERE (b.scope_id, b.attempt_id) = (a.scope_id, a.attempt_id)
$$;
REVOKE ALL ON FUNCTION v2.telegram_planning_grant_pins(v2.telegram_planning_attempts) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_grant_pins(v2.telegram_planning_attempts) TO v2_policy;

GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE OR REPLACE FUNCTION v2.claim_telegram_planning(target_goal text, logical_run text, cursor_sequence bigint, cursor_token text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  env text := v2.setting('environment');
  now_at timestamptz := date_trunc('milliseconds', clock_timestamp());
  g record;
  h record;
  req record;
  topic record;
  latest record;
  win record;
  saved v2.telegram_planning_attempts;
  natural_key jsonb;
  attempt_key text;
  plan_key text;
  grant_key text;
  until_at timestamptz;
  provider_until timestamptz;
  claims jsonb;
  provider jsonb;
  slot text;
  pin jsonb;
  binding_name text;
  shape record;
  resource_key text;
  row_grant text;
  row_until timestamptz;
  capability jsonb;
  state text;
  pins jsonb;
BEGIN
  IF NOT v2.telegram_planning_actor(s) OR NOT EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton
      AND (d.environment_id, d.policy_digest) = (env, v2.setting('policy'))) THEN
    RETURN '"unclaimable"'::jsonb;
  END IF;
  SELECT x.owner_actor, x.owner_id, x.body INTO g FROM v2.goals x
    WHERE (x.scope_id, x.goal_id) = (s, target_goal) AND x.body->>'environmentId' = env;
  IF NOT FOUND THEN RETURN '"unclaimable"'::jsonb; END IF;
  SELECT x.plan_id, x.scope_epoch, x.workflow_key, x.workflow_lineage, x.workflow_phase, x.workflow_fenced,
      x.workflow_terminal_pending, x.intake_digest
    INTO h FROM v2.goal_heads x WHERE (x.scope_id, x.goal_id) = (s, target_goal);
  IF NOT FOUND OR h.workflow_key IS NULL OR ('goal-' || h.workflow_key) <> logical_run OR h.workflow_lineage IS NULL
      OR h.intake_digest IS NOT NULL OR h.workflow_fenced OR h.workflow_terminal_pending OR h.plan_id IS NOT NULL
      OR h.workflow_phase IS DISTINCT FROM 'intake' THEN
    RETURN '"unclaimable"'::jsonb;
  END IF;
  -- The create committed and was projected at exactly this cursor on the Goal's own lineage.
  IF NOT EXISTS (SELECT 1 FROM v2.outbox o JOIN v2.workflow_steps w USING (scope_id, goal_id, sequence)
      WHERE (o.scope_id, o.goal_id, o.sequence) = (s, target_goal, cursor_sequence) AND o.workflow_control->>'kind' = 'create'
        AND w.token = cursor_token AND w.lineage = h.workflow_lineage) THEN
    RETURN '"unclaimable"'::jsonb;
  END IF;
  SELECT b.request_namespace, b.request_id, r.request_revision, r.input_digest INTO req
    FROM v2.request_bindings b JOIN v2.request_revisions r USING (environment_id, scope_id, request_namespace, request_id)
    WHERE (b.environment_id, b.scope_id, b.goal_id) = (env, s, target_goal)
    ORDER BY r.request_revision DESC LIMIT 1;
  IF NOT FOUND THEN RETURN '"unclaimable"'::jsonb; END IF;
  SELECT tb.binding_id, c.generation, c.route_id INTO topic
    FROM v2.telegram_bindings tb
    JOIN v2.telegram_intake_topics c ON (c.environment_id, c.bot_id, c.chat_id, c.topic_id) = (tb.environment_id, tb.bot_id, tb.chat_id, tb.topic_id)
    JOIN v2.telegram_intake_routes r ON r.route_id = c.route_id AND r.active AND (r.environment_id, r.scope_id) = (env, s)
    WHERE (tb.environment_id, tb.scope_id, tb.goal_id) = (env, s, target_goal) AND tb.active AND c.goal_id = target_goal
      AND tb.binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$';
  IF NOT FOUND THEN RETURN '"unclaimable"'::jsonb; END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.goal_evidence_origins o WHERE (o.scope_id, o.goal_id, o.evidence_scope_id, o.brain_id, o.origin)
      = (s, target_goal, s, 'telegram-intake', 'direct')) THEN
    RETURN '"unclaimable"'::jsonb;
  END IF;
  -- The route's latest manifest first, its signer checked after: a re-pinned older key resurrects nothing.
  SELECT m.revision, m.manifest_digest, m.signer_digest, m.body INTO latest FROM v2.telegram_planning_manifests m
    WHERE (m.environment_id, m.route_id, m.scope_id) = (env, topic.route_id, s) ORDER BY m.revision DESC LIMIT 1;
  IF NOT FOUND OR NOT EXISTS (SELECT 1 FROM v2.g5_owner_key_pin k
      WHERE (k.environment_id, k.spki_digest) = (env, latest.signer_digest)) THEN
    RETURN '"manifest_unpinned"'::jsonb;
  END IF;
  claims := latest.body->'claims';
  provider := claims->'providerGrantPolicy';
  -- The worker's full planning profile (tgp1b-producer.md §0) and an active Owner; a manifest without the provider
  -- policy (publish-only) parks.
  IF (claims#>>'{worker,actorId}', claims#>>'{worker,principalId}') IS DISTINCT FROM (v2.setting('actor'), v2.setting('principal'))
      OR (claims#>>'{publishGrantPolicy,grantor,actorId}', claims#>>'{publishGrantPolicy,grantor,principalId}')
        IS DISTINCT FROM (g.owner_actor::text, g.owner_id::text)
      OR claims#>>'{publishGrantPolicy,operation}' IS DISTINCT FROM 'plan.publish'
      OR (claims#>>'{publishGrantPolicy,maxTtlSeconds}')::bigint NOT BETWEEN 1 AND 3600
      OR jsonb_typeof(provider) IS DISTINCT FROM 'object'
      OR (provider->>'ttlSeconds')::bigint NOT BETWEEN 1 AND 3600
      OR provider->>'policyVersion' IS NULL OR provider->>'brainId' IS NULL
      OR NOT ((claims->>'notBefore')::timestamptz <= now_at AND now_at < (claims->>'notAfter')::timestamptz)
      OR NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (s, v2.setting('actor'), v2.setting('principal'))
        AND m.active AND m.role = 'service' AND m.epoch::text = v2.setting('epoch')
        AND m.privileges::text[] @> ARRAY['command','dispatch','read','export']
        AND m.purposes::text[] @> ARRAY['command','planning','reason','verify'])
      OR NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (s, g.owner_actor, g.owner_id)
        AND m.active AND m.role = 'owner') THEN
    RETURN '"manifest_mismatch"'::jsonb;
  END IF;
  -- Both pinned launchers are the registered, enabled read-only launchers of their slot for the signed window.
  FOREACH slot IN ARRAY ARRAY['synthesis', 'challenger'] LOOP
    pin := provider->'launchers'->slot;
    IF pin IS NULL OR pin->>'destination' IS DISTINCT FROM (CASE slot WHEN 'synthesis' THEN 'openrouter' ELSE 'claude' END)
        OR NOT EXISTS (SELECT 1 FROM v2.tool_manifests t JOIN v2.tool_enablement e USING (scope_id, manifest_id, manifest_version)
          WHERE (t.scope_id, t.manifest_id, t.manifest_version) = (s, pin->>'manifestId', pin->>'manifestVersion') AND e.enabled
            AND t.digest = pin->>'manifestHash' AND t.body->>'destination' = pin->>'destination'
            AND t.body->>'approvalClass' = 'read_only' AND t.body#>>'{capability,capabilityId}' = pin->>'manifestId'
            AND t.body->>'rateScopeId' = claims#>>'{budget,windowId}' AND t.body->>'budgetScopeId' = claims#>>'{budget,windowId}') THEN
      RETURN '"manifest_mismatch"'::jsonb;
    END IF;
  END LOOP;
  -- The signed budget window is open now; it bounds every grant of the attempt.
  SELECT w.ends_at INTO win FROM v2.reasoning_windows w
    WHERE (w.scope_id, w.window_id) = (s, claims#>>'{budget,windowId}') AND w.lane = 'g3' AND w.starts_at <= now_at AND now_at < w.ends_at;
  IF NOT FOUND THEN RETURN '"manifest_mismatch"'::jsonb; END IF;

  natural_key := jsonb_build_object('environmentId', env, 'scopeId', s, 'goalId', target_goal, 'logicalRunId', logical_run,
    'requestNamespace', req.request_namespace, 'requestId', req.request_id, 'requestRevision', req.request_revision,
    'createLineage', h.workflow_lineage::text, 'createSequence', cursor_sequence, 'createToken', cursor_token);
  SELECT * INTO saved FROM v2.telegram_planning_attempts a WHERE (a.scope_id, a.goal_id, a.request_revision) = (s, target_goal, req.request_revision);
  IF FOUND THEN
    IF (saved.environment_id, saved.logical_run_id, saved.request_namespace, saved.request_id, saved.create_lineage::text,
        saved.create_sequence::bigint, saved.create_token::text, saved.worker_actor::text, saved.worker_principal::text)
      IS DISTINCT FROM (env, logical_run, req.request_namespace, req.request_id, h.workflow_lineage::text, cursor_sequence,
        cursor_token, v2.setting('actor'), v2.setting('principal')) THEN
      RETURN '"attempt_conflict"'::jsonb;
    END IF;
    -- A replay returns the same receipt only while it still holds authority; it never reissues or extends it.
    IF (saved.manifest_revision, saved.manifest_digest::text) IS DISTINCT FROM (latest.revision, latest.manifest_digest::text) THEN
      RETURN '"manifest_changed"'::jsonb;
    END IF;
    state := v2.telegram_planning_grant_set_state(saved);
    IF state <> 'live' THEN RETURN to_jsonb(state); END IF;
  ELSE
    attempt_key := 'tgp-attempt-' || v2.g5_canonical_digest(jsonb_build_array('tgp-attempt-v1', natural_key));
    plan_key := 'tgp-plan-' || v2.g5_canonical_digest(jsonb_build_array('tgp-plan-v1', natural_key));
    grant_key := 'tgp-publish-' || v2.g5_canonical_digest(jsonb_build_array('tgp-publish-v1', natural_key));
    until_at := least(now_at + make_interval(secs => (claims#>>'{publishGrantPolicy,maxTtlSeconds}')::bigint),
      date_trunc('milliseconds', (claims->>'notAfter')::timestamptz), date_trunc('milliseconds', win.ends_at));
    provider_until := least(now_at + make_interval(secs => (provider->>'ttlSeconds')::bigint),
      date_trunc('milliseconds', (claims->>'notAfter')::timestamptz), date_trunc('milliseconds', win.ends_at));
    IF until_at <= now_at OR provider_until <= now_at THEN RETURN '"manifest_mismatch"'::jsonb; END IF;
    INSERT INTO v2.telegram_planning_attempts VALUES (attempt_key, env, s, target_goal, logical_run, req.request_namespace, req.request_id,
      req.request_revision, req.input_digest, h.workflow_lineage, cursor_sequence, cursor_token, topic.route_id, topic.binding_id,
      topic.generation, latest.revision, latest.manifest_digest, latest.signer_digest, v2.setting('actor'), v2.setting('principal'),
      v2.setting('epoch')::bigint, h.scope_epoch, plan_key, 1, grant_key, 1, 0, now_at, until_at)
    RETURNING * INTO saved;
    -- Bindings first (the grant policies look them up), then each root grant through the policy writer.
    FOREACH binding_name IN ARRAY ARRAY['publish', 'caller_preplan_synthesis', 'caller_preplan_challenger', 'caller_evidence_read',
        'caller_evidence_export', 'business_synthesis', 'business_challenger'] LOOP
      SELECT * INTO shape FROM v2.telegram_planning_grant_shape(binding_name);
      resource_key := v2.telegram_planning_grant_resource(binding_name, claims, plan_key);
      IF binding_name = 'publish' THEN
        row_grant := grant_key;
        row_until := until_at;
      ELSE
        row_grant := 'tgp-grant-' || v2.g5_canonical_digest(jsonb_build_array('tgp-grant-v1', attempt_key, binding_name,
          jsonb_build_object('kind', shape.resource_kind, 'resourceId', resource_key)));
        row_until := provider_until;
      END IF;
      capability := jsonb_build_object('version', 1,
        'capabilityId', CASE WHEN shape.business THEN resource_key ELSE row_grant END,
        'purpose', shape.purpose, 'action', shape.action, 'exportAllowed', shape.export_allowed,
        'resource', jsonb_build_object('scope', claims->'scope', 'kind', shape.resource_kind, 'resourceId', resource_key));
      INSERT INTO v2.telegram_planning_attempt_grants VALUES (s, attempt_key, binding_name, shape.resource_kind, resource_key,
        row_grant, 1, 0, v2.g5_canonical_digest(capability), now_at, row_until);
      PERFORM v2.store_policy_grant(v2.policy_grant_row(jsonb_build_object(
        'version', 1, 'kind', 'direct', 'grantId', row_grant, 'revision', 1, 'revokeEpoch', 0,
        'policyVersion', CASE WHEN binding_name = 'publish' THEN claims#>>'{publishGrantPolicy,policyVersion}' ELSE provider->>'policyVersion' END,
        'grantor', jsonb_build_object('actorId', g.owner_actor, 'principalId', g.owner_id),
        'grantee', jsonb_build_object('actorId', v2.setting('actor'), 'principalId', v2.setting('principal')),
        'granteeScope', claims->'scope', 'delegationAllowed', false,
        'issuedAt', to_char(now_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
        'expiresAt', to_char(row_until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
        'capability', capability)));
    END LOOP;
  END IF;
  pins := v2.telegram_planning_grant_pins(saved);
  RETURN jsonb_build_object('attemptId', saved.attempt_id, 'planId', saved.plan_id, 'planRevision', saved.plan_revision,
    'grant', jsonb_build_object('grantId', saved.grant_id, 'revision', saved.grant_revision, 'revokeEpoch', saved.grant_revoke_epoch),
    'grants', pins, 'grantSetDigest', v2.g5_canonical_digest(pins),
    'manifestRevision', saved.manifest_revision, 'manifestDigest', saved.manifest_digest, 'routeId', saved.route_id,
    'requestRevision', saved.request_revision, 'requestDigest', saved.request_digest, 'scopeEpoch', saved.scope_epoch,
    'membershipEpoch', saved.membership_epoch,
    'issuedAt', to_char(saved.issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'expiresAt', to_char(saved.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
END $$;
ALTER FUNCTION v2.claim_telegram_planning(text,text,bigint,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.claim_telegram_planning(text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claim_telegram_planning(text,text,bigint,text) TO v2_app;

-- Live authority of a claimed attempt (0114 contract), now over the full worker profile and the whole grant set, with
-- the receipt's grant-set digest: a turn carrying another attempt's (or a stale) set is not this attempt's. The 0114
-- three-argument form is dropped, so nothing can still ask without the set.
DROP FUNCTION v2.telegram_planning_live(text,text,text);
CREATE FUNCTION v2.telegram_planning_live(target_attempt text, target_plan text, target_grant text, target_set_digest text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  env text := v2.setting('environment');
  a v2.telegram_planning_attempts;
  g record;
  latest record;
  state text;
BEGIN
  IF v2.setting('channel') IS DISTINCT FROM 'worker' OR v2.setting('role') IS DISTINCT FROM 'service'
      OR NOT EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton AND (d.environment_id, d.policy_digest) = (env, v2.setting('policy'))) THEN
    RETURN 'unclaimable';
  END IF;
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id, x.environment_id) = (s, target_attempt, env)
    AND (x.plan_id::text, x.grant_id::text) = (target_plan, target_grant)
    AND (x.worker_actor::text, x.worker_principal::text) = (v2.setting('actor'), v2.setting('principal'));
  IF NOT FOUND THEN RETURN 'unclaimable'; END IF;
  SELECT x.owner_actor, x.owner_id INTO g FROM v2.goals x WHERE (x.scope_id, x.goal_id) = (s, a.goal_id);
  IF NOT EXISTS (SELECT 1 FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (s, a.goal_id) AND h.plan_id IS NULL
      AND NOT h.workflow_fenced AND NOT h.workflow_terminal_pending AND h.scope_epoch = a.scope_epoch
      AND h.workflow_lineage = a.create_lineage AND ('goal-' || h.workflow_key) = a.logical_run_id) THEN
    RETURN 'unclaimable';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_intake_routes r WHERE r.route_id = a.route_id AND r.active AND (r.environment_id, r.scope_id) = (env, s))
      OR NOT EXISTS (SELECT 1 FROM v2.telegram_bindings tb WHERE tb.binding_id = a.binding_id AND tb.active
        AND (tb.environment_id, tb.scope_id, tb.goal_id) = (env, s, a.goal_id)) THEN
    RETURN 'unclaimable';
  END IF;
  SELECT m.revision, m.manifest_digest INTO latest FROM v2.telegram_planning_manifests m
    WHERE (m.environment_id, m.route_id, m.scope_id) = (env, a.route_id, s) ORDER BY m.revision DESC LIMIT 1;
  IF NOT FOUND OR (latest.revision, latest.manifest_digest::text) IS DISTINCT FROM (a.manifest_revision, a.manifest_digest::text) THEN
    RETURN 'manifest_changed';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.g5_owner_key_pin k WHERE (k.environment_id, k.spki_digest) = (env, a.signer_digest)) THEN
    RETURN 'manifest_unpinned';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (s, a.worker_actor, a.worker_principal)
        AND m.active AND m.role = 'service' AND m.epoch = a.membership_epoch
        AND m.privileges::text[] @> ARRAY['command','dispatch','read','export']
        AND m.purposes::text[] @> ARRAY['command','planning','reason','verify'])
      OR NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (s, g.owner_actor, g.owner_id)
        AND m.active AND m.role = 'owner') THEN
    RETURN 'manifest_mismatch';
  END IF;
  state := v2.telegram_planning_grant_set_state(a);
  IF state = 'live' AND v2.g5_canonical_digest(v2.telegram_planning_grant_pins(a)) IS DISTINCT FROM target_set_digest THEN
    RETURN 'grant_set_mismatch';
  END IF;
  RETURN state;
END $$;
ALTER FUNCTION v2.telegram_planning_live(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_live(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_live(text,text,text,text) TO v2_app;

-- The worker's lookup of one grant of its own attempt by (attempt, binding): never by tool or Brain alone, which two
-- concurrent Goals of one Product share. Returns the stored grant body, or NULL.
CREATE FUNCTION v2.telegram_planning_grant(target_attempt text, target_binding text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT g.body FROM v2.telegram_planning_attempts a
    JOIN v2.telegram_planning_attempt_grants b USING (scope_id, attempt_id)
    JOIN v2.grants g ON (g.scope_id, g.grant_id, g.revision, g.revoke_epoch) = (b.scope_id, b.grant_id, b.revision, b.revoke_epoch)
  WHERE (a.scope_id, a.attempt_id, a.environment_id) = (v2.selected_scope(), target_attempt, v2.setting('environment'))
    AND b.binding = target_binding AND v2.setting('channel') = 'worker' AND v2.setting('role') = 'service'
    AND (a.worker_actor::text, a.worker_principal::text) = (v2.setting('actor'), v2.setting('principal'))
    AND (g.grantee_actor, g.grantee_principal) = (a.worker_actor, a.worker_principal)
$$;
ALTER FUNCTION v2.telegram_planning_grant(text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_grant(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_grant(text,text) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
