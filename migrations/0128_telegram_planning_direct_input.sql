-- TGP-P1b (#574, tgp1b-intake-design.md §1): the Owner-signed direct-input use authorization and its attempt-bound
-- reader. The claimed worker holds no grant on the `telegram-intake` Brain (the attempt's evidence pins name the signed
-- Brain only), so the Goal's direct input never passes the generic collector. Instead:
-- * telegram_planning_input_authorizations: the live record of a signed `directInputUse` authorization, appended by the
--   manifest installer (v2_provision) only for an installed manifest that signs it, for that manifest's worker and
--   request revision. The Owner revokes it independently (revoked_at, once); nothing re-enables it.
-- * telegram_planning_direct_input_facts (private, v2_policy): for one claimed attempt and one signed use, the Goal's
--   one `input` binding in `telegram-intake`, its artifact and its complete pinned lineage, each document and source at
--   the pinned revision, ACL heads consistent, unexpired and not tombstoned; the attempt's own manifest signing the use
--   for the attempt's request revision and route, the authorization live and unexpired. NULL on any failure.
-- * telegram_planning_direct_input (v2_app): the worker's own attempt only (own_attempt), disclosure uses under its
--   `export`/`verify` binding and citation under `read`/`reason`. The caller rebuilds the canonical input from the
--   returned Goal and the bound route and requires its SHA-256 to equal the stored ref before releasing it.
-- No caller-selected ref, subject, Brain or destination is accepted.

CREATE TABLE v2.telegram_planning_input_authorizations (
  environment_id v2.id NOT NULL,
  route_id v2.id NOT NULL REFERENCES v2.telegram_intake_routes,
  authorization_id v2.id NOT NULL,
  scope_id text NOT NULL REFERENCES v2.scopes,
  manifest_digest v2.digest NOT NULL,
  worker_actor v2.id NOT NULL,
  worker_principal v2.id NOT NULL,
  request_revision v2.counter NOT NULL CHECK (request_revision > 0),
  installed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  PRIMARY KEY (environment_id, route_id, authorization_id),
  FOREIGN KEY (environment_id, route_id, manifest_digest)
    REFERENCES v2.telegram_planning_manifests (environment_id, route_id, manifest_digest)
);
ALTER TABLE v2.telegram_planning_input_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_input_authorizations FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.telegram_planning_input_authorizations FROM PUBLIC;
GRANT SELECT, INSERT ON v2.telegram_planning_input_authorizations TO v2_provision;
GRANT UPDATE (revoked_at) ON v2.telegram_planning_input_authorizations TO v2_provision;
GRANT SELECT ON v2.telegram_planning_input_authorizations TO v2_policy;
CREATE POLICY telegram_planning_input_authorization_provision_read ON v2.telegram_planning_input_authorizations
  FOR SELECT TO v2_provision USING (true);
-- Appended live, only for an installed manifest of the same route and Product that signs exactly this authorization,
-- worker and request revision.
CREATE POLICY telegram_planning_input_authorization_install ON v2.telegram_planning_input_authorizations
  FOR INSERT TO v2_provision WITH CHECK (
    revoked_at IS NULL AND EXISTS (SELECT 1 FROM v2.telegram_planning_manifests m
      WHERE (m.environment_id, m.route_id, m.manifest_digest, m.scope_id)
          = (telegram_planning_input_authorizations.environment_id, telegram_planning_input_authorizations.route_id,
             telegram_planning_input_authorizations.manifest_digest, telegram_planning_input_authorizations.scope_id)
        AND m.body#>>'{claims,directInputUse,authorizationId}' = telegram_planning_input_authorizations.authorization_id
        AND m.body#>>'{claims,directInputUse,requestRevision}' = telegram_planning_input_authorizations.request_revision::text
        AND m.body#>>'{claims,worker,actorId}' = telegram_planning_input_authorizations.worker_actor
        AND m.body#>>'{claims,worker,principalId}' = telegram_planning_input_authorizations.worker_principal));
-- Revocation sets revoked_at once; a revoked row is never updated again.
CREATE POLICY telegram_planning_input_authorization_revoke ON v2.telegram_planning_input_authorizations
  FOR UPDATE TO v2_provision USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY telegram_planning_input_authorization_policy_read ON v2.telegram_planning_input_authorizations
  FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());

GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE FUNCTION v2.telegram_planning_direct_input_facts(a v2.telegram_planning_attempts, target_use text) RETURNS jsonb
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  claims jsonb;
  direct jsonb;
  g jsonb;
  b v2.goal_evidence_bindings;
  inputs integer;
  total integer;
  good integer;
  lineage_rows jsonb;
BEGIN
  IF a.attempt_id IS NULL OR a.scope_id <> s THEN RETURN NULL; END IF;
  SELECT m.body->'claims' INTO claims FROM v2.telegram_planning_manifests m
    WHERE (m.environment_id, m.route_id, m.revision, m.manifest_digest, m.scope_id)
      = (a.environment_id, a.route_id, a.manifest_revision, a.manifest_digest, a.scope_id);
  direct := claims->'directInputUse';
  -- The attempt's own manifest signs this use for the attempt's request revision; it has not expired.
  IF direct IS NULL OR jsonb_typeof(direct) <> 'object' OR direct->>'version' <> '1'
     OR NOT (direct->'uses') ? target_use OR direct->>'requestRevision' <> a.request_revision::text
     OR (claims->>'notAfter')::timestamptz <= clock_timestamp() THEN
    RETURN NULL;
  END IF;
  -- The live record of exactly that authorization, for this route, Product and worker, not revoked.
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_planning_input_authorizations z
      WHERE (z.environment_id, z.route_id, z.authorization_id, z.scope_id) = (a.environment_id, a.route_id, direct->>'authorizationId', s)
        AND (z.worker_actor, z.worker_principal) = (a.worker_actor, a.worker_principal)
        AND z.request_revision = a.request_revision AND z.revoked_at IS NULL) THEN
    RETURN NULL;
  END IF;
  SELECT x.body INTO g FROM v2.goals x WHERE (x.scope_id, x.goal_id) = (s, a.goal_id);
  IF g IS NULL THEN RETURN NULL; END IF;
  -- Exactly one direct `input` binding of the Goal, at the attempt's request revision.
  SELECT count(*) INTO inputs FROM v2.goal_evidence_bindings x
    WHERE (x.scope_id, x.goal_id, x.artifact_scope_id, x.brain_id) = (s, a.goal_id, s, 'telegram-intake') AND x.origin->>'kind' = 'input';
  IF inputs <> 1 THEN RETURN NULL; END IF;
  SELECT * INTO b FROM v2.goal_evidence_bindings x
    WHERE (x.scope_id, x.goal_id, x.artifact_scope_id, x.brain_id) = (s, a.goal_id, s, 'telegram-intake') AND x.origin->>'kind' = 'input';
  IF b.origin->>'locator' IS DISTINCT FROM a.goal_id OR b.evidence_id <> a.goal_id
     OR b.origin->>'sourceRevision' IS DISTINCT FROM a.goal_id || ':' || a.request_revision::text
     OR NOT EXISTS (SELECT 1 FROM v2.artifacts x
       WHERE (x.scope_id, x.brain_id, x.evidence_id, x.revision, x.digest) = (s, b.brain_id, b.evidence_id, b.revision, b.digest)) THEN
    RETURN NULL;
  END IF;
  -- The binding's pinned lineage is the artifact's complete lineage now.
  IF b.lineage IS DISTINCT FROM (SELECT jsonb_agg(to_jsonb(l) ORDER BY l.document_scope_id, l.document_brain_id, l.document_id)
      FROM v2.artifact_documents l WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision) = (s, b.brain_id, b.evidence_id, b.revision)) THEN
    RETURN NULL;
  END IF;
  -- Every lineage row resolves to its pinned document and that document's source, ACL heads consistent, unexpired and
  -- not tombstoned. A missing, partial or stale row denies.
  SELECT count(*), count(d.document_id), jsonb_agg(jsonb_build_object('body', d.body, 'document_revision', d.document_revision,
      'acl_revision', d.acl_revision, 'expires_at', d.expires_at, 'source_digest', src.body->>'digest')
      ORDER BY l.document_scope_id, l.document_brain_id, l.document_id)
    INTO total, good, lineage_rows
    FROM v2.artifact_documents l
    LEFT JOIN v2.documents d
      ON (d.scope_id, d.brain_id, d.document_id, d.document_revision, d.document_digest)
       = (l.document_scope_id, l.document_brain_id, l.document_id, l.document_revision, l.document_digest)
      AND d.expires_at > clock_timestamp()
      AND NOT EXISTS (SELECT 1 FROM v2.denials t
        WHERE (t.scope_id, t.kind, t.brain_id, t.target_id) = (d.scope_id, 'tombstone_document', d.brain_id, d.document_id))
      AND EXISTS (SELECT 1 FROM v2.sources q
        WHERE (q.scope_id, q.brain_id, q.source_id, q.source_revision) = (d.scope_id, d.brain_id, d.source_id, d.source_revision)
          AND q.acl_revision = d.source_acl_revision)
    LEFT JOIN v2.sources src
      ON (src.scope_id, src.brain_id, src.source_id, src.source_revision) = (d.scope_id, d.brain_id, d.source_id, d.source_revision)
    WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision) = (s, b.brain_id, b.evidence_id, b.revision);
  IF total = 0 OR good <> total THEN RETURN NULL; END IF;
  RETURN jsonb_build_object('authorizationId', direct->>'authorizationId', 'requestRevision', a.request_revision::bigint,
    'goal', jsonb_build_object('path', g->'path', 'objective', g->'objective', 'createdAt', g->'createdAt'),
    'evidence', jsonb_build_object('brain', b.brain_id, 'ref', jsonb_build_object('evidenceId', b.evidence_id,
      'revision', b.revision::bigint, 'digest', b.digest)),
    'origin', b.origin, 'rows', lineage_rows);
END $$;
ALTER FUNCTION v2.telegram_planning_direct_input_facts(v2.telegram_planning_attempts, text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_direct_input_facts(v2.telegram_planning_attempts, text) FROM PUBLIC;

CREATE FUNCTION v2.telegram_planning_direct_input(target_attempt text, target_plan text, target_grant text, target_use text)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
BEGIN
  -- Disclosure to a signed destination runs under the worker's export binding (purpose verify); citation under its
  -- read binding (purpose reason). Any other use or session denies.
  IF target_use IN ('synthesis', 'challenger') THEN
    IF NOT v2.owned(s, 'export') OR v2.setting('action') <> 'export' OR v2.setting('purpose') <> 'verify' THEN RETURN NULL; END IF;
  ELSIF target_use = 'citation' THEN
    IF NOT v2.owned(s, 'read') OR v2.setting('action') <> 'read' OR v2.setting('purpose') <> 'reason' THEN RETURN NULL; END IF;
  ELSE
    RETURN NULL;
  END IF;
  RETURN v2.telegram_planning_direct_input_facts(v2.telegram_planning_own_attempt(target_attempt, target_plan, target_grant), target_use);
END $$;
ALTER FUNCTION v2.telegram_planning_direct_input(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_direct_input(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_direct_input(text,text,text,text) TO v2_app;

-- tgp1b-intake-design.md §1: the stored synthesis turn's digest and bound context (evidence manifest and prompt digests),
-- read by the provider adapter in its compare-and-set transaction before any dispatch. NULL for an unknown turn or one
-- without a bound context.
CREATE FUNCTION v2.claimed_turn_prompt_binding(target_turn text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT jsonb_build_object('turnDigest', t.turn_digest, 'context', t.body->'context')
  FROM v2.telegram_planning_turns t
  WHERE t.scope_id = v2.selected_scope() AND t.turn_id = target_turn AND jsonb_typeof(t.body->'context') = 'object'
$$;
ALTER FUNCTION v2.claimed_turn_prompt_binding(text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.claimed_turn_prompt_binding(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claimed_turn_prompt_binding(text) TO v2_planner_adapter;

-- I5 (tgp1b-i5-scope.md): the dispatch compare-and-set holds the recovery gate row shared through commit, taken after
-- (171,2) and before the route keys, so a policy-change writer (guard_policy_change takes the row FOR UPDATE: a grant-epoch
-- bump, an ACL or grant write) and the CAS serialize in one order. Owned by v2_recovery, which may lock the row;
-- executable by v2_policy (the CAS's owner) only. False when the gate is closed.
CREATE FUNCTION v2.lock_claimed_dispatch_gate() RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE((SELECT g.is_open FROM v2.recovery_gate g WHERE g.singleton FOR SHARE), false)
$$;
GRANT CREATE ON SCHEMA v2 TO v2_recovery;
ALTER FUNCTION v2.lock_claimed_dispatch_gate() OWNER TO v2_recovery;
REVOKE CREATE ON SCHEMA v2 FROM v2_recovery;
REVOKE ALL ON FUNCTION v2.lock_claimed_dispatch_gate() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_claimed_dispatch_gate() TO v2_policy;

-- tgp1b-revoke-cas-design.md: the dispatch compare-and-set (0124's body, both entry points) rechecks the live
-- direct-input authorization before it marks a start dispatched.
CREATE OR REPLACE FUNCTION v2.claimed_dispatch_cas(target_turn text, lease_key text, want_role text, want_route text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  env text := v2.setting('environment');
  t v2.telegram_planning_turns;
  a v2.telegram_planning_attempts;
  st v2.telegram_planning_starts;
  bot text;
  remaining double precision;
  pol text;
  fence text;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN RETURN NULL; END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF NOT FOUND OR t.body->>'role' IS DISTINCT FROM want_role OR t.body#>>'{invocation,route}' IS DISTINCT FROM want_route THEN RETURN NULL; END IF;
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, t.attempt_id);
  SELECT r.bot_id INTO bot FROM v2.telegram_intake_routes r WHERE r.route_id = a.route_id;
  IF a.attempt_id IS NULL OR bot IS NULL OR a.environment_id::text IS DISTINCT FROM env THEN RETURN NULL; END IF;
  PERFORM pg_advisory_xact_lock_shared(171, 2);
  -- I5: the gate row shared before the route keys; every liveness read below is a later READ COMMITTED statement.
  IF v2.lock_claimed_dispatch_gate() IS NOT TRUE THEN RETURN NULL; END IF;
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-manifest:' || a.environment_id || ':' || a.route_id, 0));
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-intake-binding:' || bot, 0));
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-pin:' || a.environment_id, 0));
  PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (s, a.goal_id) FOR SHARE;
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id, x.lease_id) = (s, target_turn, lease_key) FOR UPDATE;
  IF NOT FOUND OR st.dispatch_state <> 'pending' OR st.lease_expires_at <= clock_timestamp() OR st.observation IS NOT NULL
      OR st.reconciliation IS NOT NULL
      OR (st.actor_id::text, st.principal_id::text) IS DISTINCT FROM (a.worker_actor::text, a.worker_principal::text) THEN
    RETURN NULL;
  END IF;
  SELECT d.policy_digest INTO pol FROM v2.deployment d WHERE d.singleton AND d.environment_id = a.environment_id;
  fence := v2.telegram_planning_fence_state(s, env, a, t.body#>>'{claim,grantSetDigest}', st.actor_id, st.principal_id, pol);
  IF fence IS DISTINCT FROM 'live'
      OR NOT EXISTS (SELECT 1 FROM v2.reasoning_windows w JOIN v2.g3_reservations r USING (scope_id, window_id)
        WHERE (w.scope_id, w.window_id, r.invocation_id) = (s, t.window_id, t.invocation_id) AND w.lane = 'g3'
          AND clock_timestamp() >= w.starts_at AND clock_timestamp() < w.ends_at) THEN
    RETURN NULL;
  END IF;
  -- tgp1b-revoke-cas-design.md: the live Owner-signed direct-input authorization, rechecked after the route-manifest fence
  -- (shared; every revoke writer holds it exclusive through commit), in its own statement under READ COMMITTED. The use is
  -- the stored turn's role; the authorization is the attempt's pinned manifest's; the signed destination of that use is
  -- the turn's commissioned launcher destination. A synthesis turn carries its bound prompt context.
  IF v2.telegram_planning_direct_input_facts(a, want_role) IS NULL
      OR (SELECT m.body#>>ARRAY['claims', 'directInputUse', 'destinations', want_role] FROM v2.telegram_planning_manifests m
          WHERE (m.environment_id, m.route_id, m.revision, m.manifest_digest)
            = (a.environment_id, a.route_id, a.manifest_revision, a.manifest_digest)) IS DISTINCT FROM t.body#>>'{tool,destination}'
      OR (want_role = 'synthesis' AND jsonb_typeof(t.body->'context') IS DISTINCT FROM 'object') THEN
    RETURN NULL;
  END IF;
  UPDATE v2.telegram_planning_starts SET dispatch_state = 'dispatched' WHERE (scope_id, turn_id) = (s, target_turn);
  remaining := GREATEST(0, extract(epoch FROM (st.lease_expires_at - clock_timestamp())) * 1000);
  RETURN jsonb_build_object('turnId', t.turn_id, 'invocation', t.body->'invocation', 'leaseId', st.lease_id,
    'remainingMs', floor(remaining));
END $$;

-- The revoke fence at the write boundary: any change to an authorization row takes the route-manifest key exclusive
-- through commit (the key every dispatch CAS holds shared), so a revoke and a dispatch serialize in one order.
CREATE FUNCTION v2.telegram_planning_input_authorization_fence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('telegram-planning-manifest:' || NEW.environment_id || ':' || NEW.route_id, 0));
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION v2.telegram_planning_input_authorization_fence() FROM PUBLIC;
CREATE TRIGGER telegram_planning_input_authorization_fence BEFORE UPDATE ON v2.telegram_planning_input_authorizations
  FOR EACH ROW EXECUTE FUNCTION v2.telegram_planning_input_authorization_fence();

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
