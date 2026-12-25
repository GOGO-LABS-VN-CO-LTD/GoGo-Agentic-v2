-- TGP-P1b step 2 (#574, tgp1b-grant.md): one planning attempt per production Telegram request, claimed by the
-- commissioned reasoning worker after the Goal's create committed and was projected, before any provider dispatch.
-- The claim and exactly one `plan.publish` grant are written by ONE definer in ONE transaction: a failure between the
-- two inserts leaves neither. Every identifier is derived in PostgreSQL from the same natural key with its own domain
-- prefix; manifest revision, Activity retry and clock time never take part. The claim is an immutable receipt.

-- The session of the signed worker acting for planning: worker channel, service role, `planning` purpose, `command`.
CREATE FUNCTION v2.telegram_planning_actor(row_scope text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT row_scope = v2.selected_scope() AND v2.setting('channel') = 'worker' AND v2.setting('role') = 'service'
    AND v2.setting('purpose') = 'planning' AND v2.binding('command')
$$;
REVOKE ALL ON FUNCTION v2.telegram_planning_actor(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_actor(text) TO v2_policy, v2_app;

CREATE TABLE v2.telegram_planning_attempts (
  attempt_id v2.id PRIMARY KEY CHECK (attempt_id ~ '^tgp-attempt-[0-9a-f]{64}$'),
  environment_id v2.id NOT NULL,
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  logical_run_id v2.id NOT NULL,
  request_namespace v2.id NOT NULL,
  request_id v2.id NOT NULL,
  request_revision v2.counter NOT NULL CHECK (request_revision > 0),
  request_digest v2.digest NOT NULL,
  create_lineage uuid NOT NULL,
  create_sequence v2.counter NOT NULL CHECK (create_sequence > 0),
  create_token v2.digest NOT NULL,
  route_id v2.id NOT NULL,
  binding_id v2.id NOT NULL,
  topic_generation bigint NOT NULL,
  manifest_revision bigint NOT NULL,
  manifest_digest v2.digest NOT NULL,
  signer_digest v2.digest NOT NULL,
  worker_actor v2.id NOT NULL,
  worker_principal v2.id NOT NULL,
  membership_epoch v2.counter NOT NULL,
  scope_epoch v2.counter NOT NULL,
  plan_id v2.id NOT NULL CHECK (plan_id ~ '^tgp-plan-[0-9a-f]{64}$'),
  plan_revision v2.counter NOT NULL CHECK (plan_revision = 1),
  grant_id v2.id NOT NULL CHECK (grant_id ~ '^tgp-publish-[0-9a-f]{64}$'),
  grant_revision v2.counter NOT NULL CHECK (grant_revision = 1),
  grant_revoke_epoch v2.counter NOT NULL CHECK (grant_revoke_epoch = 0),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  UNIQUE (environment_id, scope_id, goal_id, logical_run_id, request_namespace, request_id, request_revision,
    create_lineage, create_sequence, create_token),
  UNIQUE (scope_id, plan_id),
  UNIQUE (scope_id, grant_id),
  -- One attempt per request revision of a Goal: a second lineage or cursor never claims again.
  UNIQUE (scope_id, goal_id, request_revision),
  FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals,
  FOREIGN KEY (environment_id, scope_id, request_namespace, request_id, request_revision) REFERENCES v2.request_revisions,
  FOREIGN KEY (environment_id, route_id, manifest_revision) REFERENCES v2.telegram_planning_manifests (environment_id, route_id, revision),
  FOREIGN KEY (environment_id, route_id, manifest_digest)
    REFERENCES v2.telegram_planning_manifests (environment_id, route_id, manifest_digest),
  FOREIGN KEY (scope_id, grant_id) REFERENCES v2.grant_epochs (scope_id, grant_id) DEFERRABLE INITIALLY DEFERRED,
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '3600 seconds')
);
ALTER TABLE v2.telegram_planning_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_attempts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.telegram_planning_attempts FROM PUBLIC;
GRANT SELECT, INSERT ON v2.telegram_planning_attempts TO v2_policy;
CREATE POLICY telegram_planning_attempt_policy_read ON v2.telegram_planning_attempts FOR SELECT TO v2_policy
  USING (scope_id = v2.selected_scope());
CREATE POLICY telegram_planning_attempt_claim ON v2.telegram_planning_attempts FOR INSERT TO v2_policy
  WITH CHECK (v2.telegram_planning_actor(scope_id) AND (worker_actor, worker_principal) = (v2.setting('actor'), v2.setting('principal'))
    AND environment_id = v2.setting('environment'));
-- The worker reads its own receipts; nobody has DML on them.
GRANT SELECT ON v2.telegram_planning_attempts TO v2_app;
CREATE POLICY telegram_planning_attempt_worker_read ON v2.telegram_planning_attempts FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') AND (worker_actor, worker_principal) = (v2.setting('actor'), v2.setting('principal')));

-- The one publish grant: exact claim, both signed subjects, resource, purpose, TTL and the deployment policy.
CREATE POLICY telegram_planning_publish_grant_append ON v2.grants FOR INSERT TO v2_policy
  WITH CHECK (grant_id ~ '^tgp-publish-[0-9a-f]{64}$' AND parent_id IS NULL AND v2.telegram_planning_actor(scope_id)
    AND (resource_kind, action, purpose, export_allowed, delegation_allowed) = ('plan', 'publish', 'planning', false, false)
    AND (grantee_scope, grantee_actor, grantee_principal) = (scope_id, v2.setting('actor'), v2.setting('principal'))
    AND grantor_scope = scope_id AND issued_policy_digest = v2.setting('policy') AND capability_id = grant_id
    AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a JOIN v2.goals g USING (scope_id, goal_id)
      WHERE (a.scope_id, a.grant_id, a.plan_id, a.issued_at, a.expires_at) = (grants.scope_id, grants.grant_id, grants.resource_id,
          grants.issued_at, grants.expires_at)
        AND (g.owner_actor, g.owner_id) = (grants.grantor_actor, grants.grantor_principal)
        AND (a.worker_actor, a.worker_principal) = (grants.grantee_actor, grants.grantee_principal)));
CREATE POLICY telegram_planning_publish_epoch_append ON v2.grant_epochs FOR INSERT TO v2_policy
  WITH CHECK (grant_id ~ '^tgp-publish-[0-9a-f]{64}$' AND revision = 1 AND revoke_epoch = 0 AND v2.telegram_planning_actor(scope_id));

-- What the definer reads beyond earlier grants: the create projection and the active intake Topic of this Goal.
-- Columns the claim and live definers read that earlier grants to v2_policy do not cover. Row policies exist already
-- (routes/topics 0099); goal_heads, goals, the pin and outbox scope/goal/control columns come from 0068/0085/0093.
GRANT SELECT (route_id) ON v2.telegram_intake_routes TO v2_policy;
GRANT SELECT (generation, route_id, goal_id) ON v2.telegram_intake_topics TO v2_policy;
GRANT SELECT (sequence) ON v2.outbox TO v2_policy;
GRANT SELECT (scope_id, goal_id, sequence, lineage, token) ON v2.workflow_steps TO v2_policy;
CREATE POLICY telegram_planning_outbox_read ON v2.outbox FOR SELECT TO v2_policy USING (v2.telegram_planning_actor(scope_id));
CREATE POLICY telegram_planning_step_read ON v2.workflow_steps FOR SELECT TO v2_policy USING (v2.telegram_planning_actor(scope_id));

GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.claim_telegram_planning(target_goal text, logical_run text, cursor_sequence bigint, cursor_token text)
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
  saved v2.telegram_planning_attempts;
  natural_key jsonb;
  attempt_key text;
  plan_key text;
  grant_key text;
  until_at timestamptz;
  claims jsonb;
  receipt jsonb;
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
  IF (claims#>>'{worker,actorId}', claims#>>'{worker,principalId}') IS DISTINCT FROM (v2.setting('actor'), v2.setting('principal'))
      OR (claims#>>'{publishGrantPolicy,grantor,actorId}', claims#>>'{publishGrantPolicy,grantor,principalId}')
        IS DISTINCT FROM (g.owner_actor::text, g.owner_id::text)
      OR claims#>>'{publishGrantPolicy,operation}' IS DISTINCT FROM 'plan.publish'
      OR (claims#>>'{publishGrantPolicy,maxTtlSeconds}')::bigint NOT BETWEEN 1 AND 3600
      OR NOT ((claims->>'notBefore')::timestamptz <= now_at AND now_at < (claims->>'notAfter')::timestamptz)
      OR NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (s, v2.setting('actor'), v2.setting('principal'))
        AND m.active AND m.role = 'service' AND m.epoch::text = v2.setting('epoch')
        AND 'command' = ANY(m.privileges::text[]) AND m.purposes::text[] @> ARRAY['command','planning'])
      OR NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (s, g.owner_actor, g.owner_id)
        AND m.active AND m.role = 'owner') THEN
    RETURN '"manifest_mismatch"'::jsonb;
  END IF;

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
    IF saved.expires_at <= now_at THEN RETURN '"grant_expired"'::jsonb; END IF;
    IF EXISTS (SELECT 1 FROM v2.denials d WHERE (d.scope_id, d.kind, d.target_id) = (s, 'revoke_grant', saved.grant_id))
        OR NOT EXISTS (SELECT 1 FROM v2.grant_epochs e WHERE (e.scope_id, e.grant_id, e.revision, e.revoke_epoch)
          = (s, saved.grant_id, saved.grant_revision, saved.grant_revoke_epoch)) THEN
      RETURN '"grant_revoked"'::jsonb;
    END IF;
  ELSE
    attempt_key := 'tgp-attempt-' || v2.g5_canonical_digest(jsonb_build_array('tgp-attempt-v1', natural_key));
    plan_key := 'tgp-plan-' || v2.g5_canonical_digest(jsonb_build_array('tgp-plan-v1', natural_key));
    grant_key := 'tgp-publish-' || v2.g5_canonical_digest(jsonb_build_array('tgp-publish-v1', natural_key));
    until_at := least(now_at + make_interval(secs => (claims#>>'{publishGrantPolicy,maxTtlSeconds}')::bigint),
      date_trunc('milliseconds', (claims->>'notAfter')::timestamptz));
    IF until_at <= now_at THEN RETURN '"manifest_mismatch"'::jsonb; END IF;
    INSERT INTO v2.telegram_planning_attempts VALUES (attempt_key, env, s, target_goal, logical_run, req.request_namespace, req.request_id,
      req.request_revision, req.input_digest, h.workflow_lineage, cursor_sequence, cursor_token, topic.route_id, topic.binding_id,
      topic.generation, latest.revision, latest.manifest_digest, latest.signer_digest, v2.setting('actor'), v2.setting('principal'),
      v2.setting('epoch')::bigint, h.scope_epoch, plan_key, 1, grant_key, 1, 0, now_at, until_at)
    RETURNING * INTO saved;
    PERFORM v2.store_policy_grant(v2.policy_grant_row(jsonb_build_object(
      'version', 1, 'kind', 'direct', 'grantId', grant_key, 'revision', 1, 'revokeEpoch', 0,
      'policyVersion', claims#>>'{publishGrantPolicy,policyVersion}',
      'grantor', jsonb_build_object('actorId', g.owner_actor, 'principalId', g.owner_id),
      'grantee', jsonb_build_object('actorId', v2.setting('actor'), 'principalId', v2.setting('principal')),
      'granteeScope', claims->'scope', 'delegationAllowed', false,
      'issuedAt', to_char(now_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'expiresAt', to_char(until_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'capability', jsonb_build_object('version', 1, 'capabilityId', grant_key, 'purpose', 'planning', 'action', 'publish',
        'exportAllowed', false, 'resource', jsonb_build_object('scope', claims->'scope', 'kind', 'plan', 'resourceId', plan_key)))));
  END IF;
  receipt := jsonb_build_object('attemptId', saved.attempt_id, 'planId', saved.plan_id, 'planRevision', saved.plan_revision,
    'grant', jsonb_build_object('grantId', saved.grant_id, 'revision', saved.grant_revision, 'revokeEpoch', saved.grant_revoke_epoch),
    'manifestRevision', saved.manifest_revision, 'manifestDigest', saved.manifest_digest, 'routeId', saved.route_id,
    'requestRevision', saved.request_revision, 'requestDigest', saved.request_digest, 'scopeEpoch', saved.scope_epoch,
    'membershipEpoch', saved.membership_epoch,
    'issuedAt', to_char(saved.issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'expiresAt', to_char(saved.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
  RETURN receipt;
END $$;
ALTER FUNCTION v2.claim_telegram_planning(text,text,bigint,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.claim_telegram_planning(text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claim_telegram_planning(text,text,bigint,text) TO v2_app;

-- Live authority of a claimed attempt, rechecked inside every provider-start (and later publish) transaction on that
-- transaction's own connection. The caller holds the shared recovery lock, the open gate and the route/binding/pin keys.
-- Any purpose of the signed worker may ask (the start transaction runs under `reason`); only the attempt's own worker
-- session gets an answer about it. Returns 'live' or the parking code; it never writes and never extends anything.
CREATE FUNCTION v2.telegram_planning_live(target_attempt text, target_plan text, target_grant text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  env text := v2.setting('environment');
  a v2.telegram_planning_attempts;
  g record;
  latest record;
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
        AND 'command' = ANY(m.privileges::text[]) AND m.purposes::text[] @> ARRAY['command','planning'])
      OR NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (s, g.owner_actor, g.owner_id)
        AND m.active AND m.role = 'owner') THEN
    RETURN 'manifest_mismatch';
  END IF;
  IF a.expires_at <= clock_timestamp() THEN RETURN 'grant_expired'; END IF;
  IF EXISTS (SELECT 1 FROM v2.denials d WHERE (d.scope_id, d.kind, d.target_id) = (s, 'revoke_grant', a.grant_id))
      OR NOT EXISTS (SELECT 1 FROM v2.grant_epochs e WHERE (e.scope_id, e.grant_id, e.revision, e.revoke_epoch)
        = (s, a.grant_id, a.grant_revision, a.grant_revoke_epoch)) THEN
    RETURN 'grant_revoked';
  END IF;
  RETURN 'live';
END $$;
ALTER FUNCTION v2.telegram_planning_live(text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_live(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_live(text,text,text) TO v2_app;

-- Write-side fence (tgp1b-grant.md "thứ tự revoke"). Memberships, grants, grant epochs, identity bindings and the
-- deployment already take the recovery gate FOR UPDATE (0003/0026 lock_policy_change), which a planning transaction holds
-- exclusively. The route, its Topic binding and the Owner key pin do not: each writer here takes the exclusive form of the
-- advisory key the planning transaction holds shared, so a deactivation or rotation either commits first and is seen,
-- or waits for the claim, provider start or publish to commit.
CREATE FUNCTION v2.telegram_planning_route_fence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('telegram-planning-manifest:' || OLD.environment_id || ':' || OLD.route_id, 0));
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('telegram-planning-manifest:' || NEW.environment_id || ':' || NEW.route_id, 0));
  RETURN NEW;
END
$$;
CREATE TRIGGER telegram_planning_route_fence BEFORE INSERT OR UPDATE OR DELETE ON v2.telegram_intake_routes
  FOR EACH ROW EXECUTE FUNCTION v2.telegram_planning_route_fence();
REVOKE ALL ON FUNCTION v2.telegram_planning_route_fence() FROM PUBLIC;

-- 0099 fences only bindings that become active; a deactivation (or delete) must wait for a planning holder too.
CREATE FUNCTION v2.telegram_planning_binding_fence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('telegram-intake-binding:' || OLD.bot_id, 0));
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER telegram_planning_binding_fence BEFORE UPDATE OR DELETE ON v2.telegram_bindings
  FOR EACH ROW EXECUTE FUNCTION v2.telegram_planning_binding_fence();
REVOKE ALL ON FUNCTION v2.telegram_planning_binding_fence() FROM PUBLIC;

CREATE FUNCTION v2.telegram_planning_pin_fence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('telegram-planning-pin:' || OLD.environment_id, 0));
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('telegram-planning-pin:' || NEW.environment_id, 0));
  RETURN NEW;
END
$$;
CREATE TRIGGER telegram_planning_pin_fence BEFORE INSERT OR UPDATE OR DELETE ON v2.g5_owner_key_pin
  FOR EACH ROW EXECUTE FUNCTION v2.telegram_planning_pin_fence();
REVOKE ALL ON FUNCTION v2.telegram_planning_pin_fence() FROM PUBLIC;

-- The claim takes the recovery gate exclusively before the Goal lock, because its grant insert must (0003
-- lock_policy_change), so no shared gate holder can be waiting on this Goal. The caller holds the shared recovery
-- advisory lock (171, 2) first, then binds its tenant settings, then calls this.
CREATE FUNCTION v2.lock_telegram_planning_gate(watermark text, head_hash text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF NOT v2.telegram_planning_actor(v2.selected_scope()) THEN RETURN false; END IF;
  RETURN COALESCE((SELECT g.is_open AND g.watermark::text = $1 AND g.head = $2
    FROM v2.recovery_gate g WHERE g.singleton FOR UPDATE), false);
END $$;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
GRANT CREATE ON SCHEMA v2 TO v2_recovery;
ALTER FUNCTION v2.lock_telegram_planning_gate(text,text) OWNER TO v2_recovery;
REVOKE CREATE ON SCHEMA v2 FROM v2_recovery;
REVOKE ALL ON FUNCTION v2.lock_telegram_planning_gate(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_telegram_planning_gate(text,text) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_actor(text) TO v2_recovery;
