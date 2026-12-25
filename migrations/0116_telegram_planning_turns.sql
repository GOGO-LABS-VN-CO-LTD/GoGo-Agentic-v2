-- TGP-P1b storage commit 1 (#574, tgp1b-storage.md §1-§2): storage of a claimed production planning attempt, keyed by
-- attempt + slot from prepare to receipt. No plan, task, execution or lease row is written: `plan_versions` stays
-- empty until `publish_plan` (commit 2). Every identifier is derived here from (attempt, slot) with its own domain.
--
-- * telegram_planning_snapshots: the one immutable source pin of an attempt (first writer wins), written by the
--   trusted snapshot writer (v2_provision) after the GitHub reader resolved the signed base ref and read each signed
--   snapshot path at that commit; every file is a sealed Goal artifact with a direct `file` origin.
-- * telegram_planning_turns: the canonical turn of one slot ('synthesis' or 'critique-<request digest>'), stored at
--   the first prepare with a fixed database time; a duplicate prepare returns it, other bytes roll back.
-- * telegram_planning_starts: the one physical start of a turn (one invocation, never re-minted on retry), its lease,
--   dispatch state, sealed observation and planner authorship; one terminal settlement per invocation (usage ledger).
-- * telegram_planning_handoffs: the sealed candidate of an attempt, its revision and critique requests, and later the
--   immutable publish binding (commit 2).
-- Writers are narrow SECURITY DEFINER functions owned by v2_policy; v2_app holds EXECUTE on the worker entry points
-- and SELECT on its own rows only; v2_provision holds EXECUTE on the snapshot writer.

CREATE TABLE v2.telegram_planning_snapshots (
  scope_id text NOT NULL,
  attempt_id v2.id NOT NULL,
  repository_id v2.id NOT NULL,
  installation_id v2.id NOT NULL,
  base_ref text NOT NULL CHECK (base_ref ~ '^[A-Za-z0-9._/-]{1,200}$'),
  commit_id text NOT NULL CHECK (commit_id ~ '^[0-9a-f]{40}$'),
  brain_id v2.id NOT NULL,
  manifest_digest v2.digest NOT NULL,
  files jsonb NOT NULL CHECK (jsonb_typeof(files) = 'array' AND jsonb_array_length(files) BETWEEN 1 AND 32),
  snapshot_digest v2.digest NOT NULL,
  recorded_at timestamptz NOT NULL,
  PRIMARY KEY (scope_id, attempt_id),
  FOREIGN KEY (scope_id, attempt_id) REFERENCES v2.telegram_planning_attempts (scope_id, attempt_id)
);

CREATE TABLE v2.telegram_planning_turns (
  scope_id text NOT NULL,
  attempt_id v2.id NOT NULL,
  slot text NOT NULL CHECK (slot ~ '^(synthesis|critique-[0-9a-f]{64})$'),
  turn_id v2.id NOT NULL CHECK (turn_id ~ '^tgp-turn-[0-9a-f]{64}$'),
  invocation_id v2.id NOT NULL CHECK (invocation_id ~ '^tgp-invocation-[0-9a-f]{64}$'),
  role text NOT NULL CHECK (role IN ('synthesis', 'challenger')),
  window_id v2.id NOT NULL,
  tool_manifest_id v2.id NOT NULL,
  tool_manifest_version v2.id NOT NULL,
  business_grant_id v2.id NOT NULL,
  snapshot_digest v2.digest NOT NULL,
  request_digest v2.digest,
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
  turn_digest v2.digest NOT NULL,
  prepared_at timestamptz NOT NULL,
  PRIMARY KEY (scope_id, attempt_id, slot),
  UNIQUE (scope_id, turn_id),
  UNIQUE (scope_id, invocation_id),
  FOREIGN KEY (scope_id, attempt_id) REFERENCES v2.telegram_planning_snapshots (scope_id, attempt_id),
  CHECK ((slot = 'synthesis') = (role = 'synthesis' AND request_digest IS NULL)),
  CHECK (slot = 'synthesis' OR slot = 'critique-' || request_digest)
);

CREATE TABLE v2.telegram_planning_starts (
  scope_id text NOT NULL,
  turn_id v2.id NOT NULL,
  invocation_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  lease_id v2.id NOT NULL,
  started_at timestamptz NOT NULL,
  lease_expires_at timestamptz NOT NULL,
  dispatch_state text NOT NULL CHECK (dispatch_state IN ('pending', 'dispatched', 'absent')),
  observation jsonb,
  author jsonb,
  -- A dispatched start whose lease ran out with no observation is closed once, with an independently verified stop
  -- proof (reasoning reconcile.ts precedent); after that no observation is accepted and it settles as lost_response.
  reconciliation jsonb,
  PRIMARY KEY (scope_id, turn_id),
  UNIQUE (scope_id, invocation_id),
  FOREIGN KEY (scope_id, turn_id) REFERENCES v2.telegram_planning_turns (scope_id, turn_id),
  FOREIGN KEY (scope_id, invocation_id) REFERENCES v2.usage_reservations (scope_id, invocation_id),
  CHECK (lease_expires_at > started_at),
  CHECK (author IS NULL OR observation IS NOT NULL),
  CHECK (observation IS NULL OR (jsonb_typeof(observation) = 'object' AND observation ? 'digest')),
  CHECK (reconciliation IS NULL OR (dispatch_state = 'dispatched' AND observation IS NULL AND author IS NULL
    AND jsonb_typeof(reconciliation) = 'object' AND reconciliation ?& ARRAY['evidenceId', 'revision', 'digest']))
);

CREATE TABLE v2.telegram_planning_handoffs (
  scope_id text NOT NULL,
  attempt_id v2.id NOT NULL,
  candidate_revision v2.counter NOT NULL CHECK (candidate_revision >= 2),
  planner_turn_id v2.id NOT NULL,
  candidate_digest v2.digest NOT NULL,
  candidate jsonb NOT NULL,
  critique_requests jsonb NOT NULL CHECK (jsonb_typeof(critique_requests) = 'array'),
  recorded_at timestamptz NOT NULL,
  command_id v2.id,
  command_hash v2.digest,
  expected_revision v2.counter,
  PRIMARY KEY (scope_id, attempt_id),
  FOREIGN KEY (scope_id, attempt_id) REFERENCES v2.telegram_planning_snapshots (scope_id, attempt_id),
  FOREIGN KEY (scope_id, planner_turn_id) REFERENCES v2.telegram_planning_starts (scope_id, turn_id),
  CHECK (num_nulls(command_id, command_hash, expected_revision) IN (0, 3))
);

DO $tables$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['telegram_planning_snapshots', 'telegram_planning_turns', 'telegram_planning_starts',
      'telegram_planning_handoffs'] LOOP
    EXECUTE format('ALTER TABLE v2.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE v2.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('REVOKE ALL ON v2.%I FROM PUBLIC', t);
    -- The definers (v2_policy) read and write by the selected scope; nobody else has DML.
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_policy', t);
    EXECUTE format('CREATE POLICY %I ON v2.%I FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope())', t || '_definer_read', t);
    EXECUTE format('CREATE POLICY %I ON v2.%I FOR INSERT TO v2_policy WITH CHECK (scope_id = v2.selected_scope())', t || '_definer_write', t);
    -- The commissioned worker reads the rows of its own attempts.
    EXECUTE format('GRANT SELECT ON v2.%I TO v2_app', t);
  END LOOP;
END $tables$;
CREATE POLICY telegram_planning_snapshots_worker_read ON v2.telegram_planning_snapshots FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a
    WHERE (a.scope_id, a.attempt_id) = (telegram_planning_snapshots.scope_id, telegram_planning_snapshots.attempt_id)
      AND (a.worker_actor, a.worker_principal) = (v2.setting('actor'), v2.setting('principal'))));
CREATE POLICY telegram_planning_turns_worker_read ON v2.telegram_planning_turns FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a
    WHERE (a.scope_id, a.attempt_id) = (telegram_planning_turns.scope_id, telegram_planning_turns.attempt_id)
      AND (a.worker_actor, a.worker_principal) = (v2.setting('actor'), v2.setting('principal'))));
CREATE POLICY telegram_planning_starts_worker_read ON v2.telegram_planning_starts FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') AND (actor_id, principal_id) = (v2.setting('actor'), v2.setting('principal')));
CREATE POLICY telegram_planning_handoffs_worker_read ON v2.telegram_planning_handoffs FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a
    WHERE (a.scope_id, a.attempt_id) = (telegram_planning_handoffs.scope_id, telegram_planning_handoffs.attempt_id)
      AND (a.worker_actor, a.worker_principal) = (v2.setting('actor'), v2.setting('principal'))));
-- Starts move only forward through their definers: dispatch state, then one observation, then one authorship.
GRANT UPDATE (dispatch_state, observation, author, reconciliation) ON v2.telegram_planning_starts TO v2_policy;
CREATE POLICY telegram_planning_starts_definer_update ON v2.telegram_planning_starts FOR UPDATE TO v2_policy
  USING (scope_id = v2.selected_scope()) WITH CHECK (scope_id = v2.selected_scope());
CREATE FUNCTION v2.freeze_telegram_planning_start() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, v2 AS $$
BEGIN
  IF (OLD.dispatch_state <> 'pending' AND NEW.dispatch_state IS DISTINCT FROM OLD.dispatch_state)
      OR (OLD.observation IS NOT NULL AND NEW.observation IS DISTINCT FROM OLD.observation)
      OR (OLD.author IS NOT NULL AND NEW.author IS DISTINCT FROM OLD.author)
      OR (OLD.reconciliation IS NOT NULL AND NEW.reconciliation IS DISTINCT FROM OLD.reconciliation)
      OR (NEW.scope_id, NEW.turn_id, NEW.invocation_id, NEW.actor_id, NEW.principal_id, NEW.lease_id, NEW.started_at,
        NEW.lease_expires_at) IS DISTINCT FROM (OLD.scope_id, OLD.turn_id, OLD.invocation_id, OLD.actor_id, OLD.principal_id,
        OLD.lease_id, OLD.started_at, OLD.lease_expires_at) THEN
    RAISE EXCEPTION 'telegram_planning_start_immutable' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER telegram_planning_start_forward BEFORE UPDATE ON v2.telegram_planning_starts
  FOR EACH ROW EXECUTE FUNCTION v2.freeze_telegram_planning_start();

-- The snapshot writer's own reads (definer, selected scope set by the provisioning transaction) and the direct `file`
-- origin of each snapshot file in the signed Brain.
CREATE POLICY telegram_planning_snapshot_binding_lookup ON v2.goal_evidence_bindings FOR SELECT TO v2_policy USING (
  artifact_scope_id = scope_id AND scope_id = v2.selected_scope() AND origin->>'kind' = 'file'
);
CREATE POLICY telegram_planning_snapshot_origin_lookup ON v2.goal_evidence_origins FOR SELECT TO v2_policy USING (
  evidence_scope_id = scope_id AND scope_id = v2.selected_scope()
);
CREATE POLICY telegram_planning_snapshot_origin_append ON v2.goal_evidence_origins FOR INSERT TO v2_policy WITH CHECK (
  origin = 'direct' AND evidence_scope_id = scope_id AND scope_id = v2.selected_scope()
  AND EXISTS (SELECT 1 FROM v2.goal_evidence_bindings b
    WHERE (b.scope_id, b.goal_id, b.artifact_scope_id, b.brain_id, b.evidence_id, b.revision, b.digest)
      = (goal_evidence_origins.scope_id, goal_evidence_origins.goal_id, goal_evidence_origins.evidence_scope_id,
         goal_evidence_origins.brain_id, goal_evidence_origins.evidence_id, goal_evidence_origins.revision,
         goal_evidence_origins.digest)
      AND b.origin->>'kind' = 'file')
  AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a WHERE (a.scope_id, a.goal_id) = (goal_evidence_origins.scope_id,
    goal_evidence_origins.goal_id))
);
CREATE POLICY telegram_planning_goal_head_read ON v2.goal_heads FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
GRANT SELECT ON v2.goal_heads TO v2_policy;
CREATE POLICY telegram_planning_reservation_read ON v2.g3_reservations FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
GRANT SELECT ON v2.g3_reservations TO v2_policy;
-- The create fence of a claimed turn runs inside the worker's reason transaction (prepare, start, dispatch), not the
-- planning-purpose claim session 0114 reads under: the same rows, for the commissioned worker of the selected scope.
CREATE POLICY telegram_planning_turn_outbox_read ON v2.outbox FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope()
  AND v2.setting('channel') = 'worker' AND v2.setting('role') = 'service' AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a
    WHERE (a.scope_id, a.goal_id) = (outbox.scope_id, outbox.goal_id)
      AND (a.worker_actor::text, a.worker_principal::text) = (v2.setting('actor'), v2.setting('principal'))));
CREATE POLICY telegram_planning_turn_step_read ON v2.workflow_steps FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope()
  AND v2.setting('channel') = 'worker' AND v2.setting('role') = 'service' AND EXISTS (SELECT 1 FROM v2.telegram_planning_attempts a
    WHERE (a.scope_id, a.goal_id) = (workflow_steps.scope_id, workflow_steps.goal_id)
      AND (a.worker_actor::text, a.worker_principal::text) = (v2.setting('actor'), v2.setting('principal'))));
-- The snapshot writer resolves the route's repository and base ref (0099 grants the fence columns only).
GRANT SELECT (repository, base_ref) ON v2.telegram_intake_routes TO v2_policy;
CREATE POLICY telegram_planning_settlement_read ON v2.usage_ledger FOR SELECT TO v2_policy
  USING (scope_id = v2.selected_scope() AND kind = 'settlement');

GRANT CREATE ON SCHEMA v2 TO v2_policy;

-- The create fence of a claimed attempt (tgp1b-storage.md §1 "claimed intake trigger"): live authority over the whole
-- grant set, the exact projected create on the attempt's lineage, phase intake, intake provisioned (direct origin, no
-- intake digest yet, as the claim), admission closed, no plan, and no control after the create, projected or not. Returns 'live' or the parking code.
CREATE FUNCTION v2.telegram_planning_fence(a v2.telegram_planning_attempts, target_set_digest text) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  state text := v2.telegram_planning_live(a.attempt_id, a.plan_id, a.grant_id, target_set_digest);
BEGIN
  IF state <> 'live' THEN RETURN state; END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (a.scope_id, a.goal_id)
      AND h.plan_id IS NULL AND NOT h.admission_open AND h.intake_digest IS NULL AND h.workflow_phase = 'intake'
      AND NOT h.workflow_fenced AND NOT h.workflow_terminal_pending AND h.workflow_resume_sequence IS NULL
      AND h.workflow_lineage = a.create_lineage AND h.workflow_sequence = a.create_sequence AND h.workflow_token = a.create_token
      AND h.scope_epoch = a.scope_epoch)
    -- Intake provisioned: the Goal's direct intake origin (0109), as the claim required.
    OR NOT EXISTS (SELECT 1 FROM v2.goal_evidence_origins o WHERE (o.scope_id, o.goal_id, o.evidence_scope_id, o.brain_id, o.origin)
      = (a.scope_id, a.goal_id, a.scope_id, 'telegram-intake', 'direct'))
    OR NOT EXISTS (SELECT 1 FROM v2.outbox o JOIN v2.workflow_steps w USING (scope_id, goal_id, sequence)
      WHERE (o.scope_id, o.goal_id, o.sequence) = (a.scope_id, a.goal_id, a.create_sequence)
        AND o.workflow_control->>'kind' = 'create' AND w.token = a.create_token AND w.lineage = a.create_lineage)
    -- No control after the create, projected or not. Non-control events (usage, phase notices) do not move the fence.
    OR EXISTS (SELECT 1 FROM v2.outbox o WHERE (o.scope_id, o.goal_id) = (a.scope_id, a.goal_id) AND o.sequence > a.create_sequence
      AND o.workflow_control IS NOT NULL) THEN
    RETURN 'create_fence_moved';
  END IF;
  RETURN 'live';
END $$;
REVOKE ALL ON FUNCTION v2.telegram_planning_fence(v2.telegram_planning_attempts, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_fence(v2.telegram_planning_attempts, text) TO v2_policy;

-- The worker's own attempt by its receipt identifiers, or nothing.
CREATE FUNCTION v2.telegram_planning_own_attempt(target_attempt text, target_plan text, target_grant text)
RETURNS v2.telegram_planning_attempts LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT a.* FROM v2.telegram_planning_attempts a
  WHERE (a.scope_id, a.attempt_id, a.environment_id) = (v2.selected_scope(), target_attempt, v2.setting('environment'))
    AND (a.plan_id::text, a.grant_id::text) = (target_plan, target_grant)
    AND (a.worker_actor::text, a.worker_principal::text) = (v2.setting('actor'), v2.setting('principal'))
    AND v2.setting('channel') = 'worker' AND v2.setting('role') = 'service'
$$;
REVOKE ALL ON FUNCTION v2.telegram_planning_own_attempt(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_own_attempt(text,text,text) TO v2_policy;

-- The ordered pin of a snapshot (path, digest, exact evidence ref) and its digest; the turn's `snapshot` spec is
-- (repositoryId, commit, files[path,digest]).
CREATE FUNCTION v2.telegram_planning_snapshot_spec(s v2.telegram_planning_snapshots) RETURNS jsonb
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT jsonb_build_object('repositoryId', s.repository_id, 'commit', s.commit_id,
    'files', (SELECT jsonb_agg(jsonb_build_object('path', f->>'path', 'digest', f->>'digest') ORDER BY ord)
      FROM jsonb_array_elements(s.files) WITH ORDINALITY AS x(f, ord)))
$$;
REVOKE ALL ON FUNCTION v2.telegram_planning_snapshot_spec(v2.telegram_planning_snapshots) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_snapshot_spec(v2.telegram_planning_snapshots) TO v2_policy;

-- The direct `file` origin of one snapshot file: the Goal's own `file` binding in the signed Brain, same digest. The
-- same origin again is a no-op; anything else is refused. Called by the snapshot writer's v2_provision transaction.
CREATE FUNCTION v2.record_telegram_planning_file_origin(target_attempt text, evidence_brain text, evidence text,
  evidence_revision bigint, evidence_digest text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  a v2.telegram_planning_attempts;
  saved record;
BEGIN
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, target_attempt);
  IF NOT FOUND OR evidence_brain IS DISTINCT FROM (SELECT m.body#>>'{claims,providerGrantPolicy,brainId}'
        FROM v2.telegram_planning_manifests m
        WHERE (m.environment_id, m.route_id, m.revision, m.manifest_digest) = (a.environment_id, a.route_id, a.manifest_revision, a.manifest_digest))
      OR NOT EXISTS (SELECT 1 FROM v2.goal_evidence_bindings b
        WHERE (b.scope_id, b.goal_id, b.artifact_scope_id, b.brain_id, b.evidence_id, b.revision, b.digest)
          = (s, a.goal_id, s, evidence_brain, evidence, evidence_revision, evidence_digest) AND b.origin->>'kind' = 'file') THEN
    RAISE EXCEPTION 'telegram_planning_file_origin_denied' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('["goal_evidence_origins",' || to_json(s)::text || ','
    || to_json(a.goal_id::text)::text || ',' || to_json(s)::text || ',' || to_json(evidence_brain)::text || ','
    || to_json(evidence)::text || ',' || evidence_revision::text || ']', 0));
  SELECT o.origin, o.digest INTO saved FROM v2.goal_evidence_origins o
    WHERE (o.scope_id, o.goal_id, o.evidence_scope_id, o.brain_id, o.evidence_id, o.revision)
      = (s, a.goal_id, s, evidence_brain, evidence, evidence_revision);
  IF FOUND THEN
    IF saved.origin = 'direct' AND saved.digest = evidence_digest THEN RETURN; END IF;
    RAISE EXCEPTION 'evidence_origin_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.goal_evidence_origins (scope_id, goal_id, evidence_scope_id, brain_id, evidence_id, revision, digest, origin)
    VALUES (s, a.goal_id, s, evidence_brain, evidence, evidence_revision, evidence_digest, 'direct');
END $$;
ALTER FUNCTION v2.record_telegram_planning_file_origin(text,text,text,bigint,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_file_origin(text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_file_origin(text,text,text,bigint,text) TO v2_provision;

-- The snapshot pin of an attempt. The repository, installation and base ref are the signed profile's for the route,
-- the files are exactly the signed `snapshotPaths` in order, each with a direct `file` origin at this commit. The first
-- writer wins; a later writer gets the stored row back and compares (a moved branch never replaces the pin).
CREATE FUNCTION v2.record_telegram_planning_snapshot(target_attempt text, repository text, installation text,
  ref text, commit_key text, file_pins jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  a v2.telegram_planning_attempts;
  claims jsonb;
  route record;
  repo jsonb;
  saved v2.telegram_planning_snapshots;
  brain text;
  pin jsonb;
  ordinal int := 0;
BEGIN
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, target_attempt);
  IF NOT FOUND THEN RAISE EXCEPTION 'telegram_planning_snapshot_denied' USING ERRCODE = '42501'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('["telegram_planning_snapshots",' || to_json(s)::text || ','
    || to_json(target_attempt)::text || ']', 0));
  SELECT * INTO saved FROM v2.telegram_planning_snapshots x WHERE (x.scope_id, x.attempt_id) = (s, target_attempt);
  IF FOUND THEN RETURN to_jsonb(saved); END IF;
  SELECT m.body->'claims' INTO claims FROM v2.telegram_planning_manifests m
    WHERE (m.environment_id, m.route_id, m.revision, m.manifest_digest) = (a.environment_id, a.route_id, a.manifest_revision, a.manifest_digest)
      AND m.revision = (SELECT max(l.revision) FROM v2.telegram_planning_manifests l WHERE (l.environment_id, l.route_id) = (a.environment_id, a.route_id));
  SELECT r.repository, r.base_ref INTO route FROM v2.telegram_intake_routes r WHERE r.route_id = a.route_id AND r.active
    AND (r.environment_id, r.scope_id) = (a.environment_id, s);
  IF claims IS NULL OR route IS NULL THEN RAISE EXCEPTION 'telegram_planning_snapshot_denied' USING ERRCODE = '42501'; END IF;
  SELECT x INTO repo FROM jsonb_array_elements(claims->'repositories') x
    WHERE x->>'repository' = route.repository AND x->>'baseRef' = route.base_ref;
  brain := claims#>>'{providerGrantPolicy,brainId}';
  IF repo IS NULL OR repo->>'repositoryId' IS DISTINCT FROM repository OR repo->>'installationId' IS DISTINCT FROM installation
      OR repo->>'baseRef' IS DISTINCT FROM ref OR commit_key !~ '^[0-9a-f]{40}$' OR jsonb_typeof(file_pins) <> 'array'
      OR jsonb_array_length(file_pins) <> jsonb_array_length(repo->'snapshotPaths') THEN
    RAISE EXCEPTION 'telegram_planning_snapshot_denied' USING ERRCODE = '42501';
  END IF;
  FOR pin IN SELECT value FROM jsonb_array_elements(file_pins) LOOP
    IF pin->>'path' IS DISTINCT FROM repo->'snapshotPaths'->>ordinal OR pin->>'digest' !~ '^[0-9a-f]{64}$'
        OR pin#>>'{evidence,brain}' IS DISTINCT FROM brain OR pin#>>'{evidence,ref,digest}' IS DISTINCT FROM pin->>'digest'
        OR NOT EXISTS (SELECT 1 FROM v2.goal_evidence_bindings b JOIN v2.goal_evidence_origins o
            ON (o.scope_id, o.goal_id, o.evidence_scope_id, o.brain_id, o.evidence_id, o.revision, o.digest)
              = (b.scope_id, b.goal_id, b.artifact_scope_id, b.brain_id, b.evidence_id, b.revision, b.digest)
          WHERE (b.scope_id, b.goal_id, b.artifact_scope_id, b.brain_id, b.evidence_id, b.revision, b.digest)
              = (s, a.goal_id, s, brain, pin#>>'{evidence,ref,evidenceId}', (pin#>>'{evidence,ref,revision}')::bigint, pin->>'digest')
            AND o.origin = 'direct' AND b.origin->>'kind' = 'file' AND b.origin->>'repositoryId' = repository
            AND b.origin->>'installationId' = installation AND b.origin->>'sourceRevision' = commit_key
            AND b.origin->>'locator' = pin->>'path') THEN
      RAISE EXCEPTION 'telegram_planning_snapshot_denied' USING ERRCODE = '42501';
    END IF;
    ordinal := ordinal + 1;
  END LOOP;
  INSERT INTO v2.telegram_planning_snapshots VALUES (s, target_attempt, repository, installation, ref, commit_key, brain,
    a.manifest_digest, file_pins, v2.g5_canonical_digest(jsonb_build_object('repositoryId', repository, 'commit', commit_key,
      'files', file_pins)), date_trunc('milliseconds', clock_timestamp()))
  RETURNING * INTO saved;
  RETURN to_jsonb(saved);
END $$;
ALTER FUNCTION v2.record_telegram_planning_snapshot(text,text,text,text,text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_snapshot(text,text,text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_snapshot(text,text,text,text,text,jsonb) TO v2_provision;

-- The stored pin of an attempt, or NULL, read first by the snapshot writer's transaction (under the same per-attempt
-- lock the pin write takes) so a writer that lost the race writes no artifact for a moved branch.
CREATE FUNCTION v2.telegram_planning_snapshot_pin(target_attempt text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  saved v2.telegram_planning_snapshots;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('["telegram_planning_snapshots",' || to_json(s)::text || ','
    || to_json(target_attempt)::text || ']', 0));
  SELECT * INTO saved FROM v2.telegram_planning_snapshots x WHERE (x.scope_id, x.attempt_id) = (s, target_attempt);
  RETURN CASE WHEN FOUND THEN to_jsonb(saved) END;
END $$;
ALTER FUNCTION v2.telegram_planning_snapshot_pin(text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_snapshot_pin(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_snapshot_pin(text) TO v2_provision;

-- Prepare: the canonical turn of one slot, stored once with a fixed database time. The worker sends only the bytes it
-- built from read rows; every binding the database owns is checked against them here. A duplicate with the same bytes
-- returns the stored turn; other bytes roll back.
CREATE FUNCTION v2.prepare_telegram_planning_turn(target_attempt text, target_plan text, target_grant text,
  target_set_digest text, target_slot text, turn jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  a v2.telegram_planning_attempts;
  snap v2.telegram_planning_snapshots;
  claims jsonb;
  state text;
  role_name text := CASE WHEN target_slot = 'synthesis' THEN 'synthesis' ELSE 'challenger' END;
  launcher jsonb;
  business_binding text := CASE WHEN target_slot = 'synthesis' THEN 'business_synthesis' ELSE 'business_challenger' END;
  business record;
  turn_key text := 'tgp-turn-' || v2.g5_canonical_digest(jsonb_build_array('tgp-turn-v1', target_attempt, target_slot));
  invocation_key text := 'tgp-invocation-' || v2.g5_canonical_digest(jsonb_build_array('tgp-invocation-v1', target_attempt, target_slot));
  saved v2.telegram_planning_turns;
  digest_now text := v2.g5_canonical_digest(turn);
BEGIN
  a := v2.telegram_planning_own_attempt(target_attempt, target_plan, target_grant);
  IF a.attempt_id IS NULL OR target_slot !~ '^(synthesis|critique-[0-9a-f]{64})$' THEN RETURN '"unclaimable"'::jsonb; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('["telegram_planning_turns",' || to_json(s)::text || ','
    || to_json(target_attempt)::text || ',' || to_json(target_slot)::text || ']', 0));
  state := v2.telegram_planning_fence(a, target_set_digest);
  IF state <> 'live' THEN RETURN to_jsonb(state); END IF;
  SELECT * INTO snap FROM v2.telegram_planning_snapshots x WHERE (x.scope_id, x.attempt_id) = (s, target_attempt);
  IF NOT FOUND THEN RETURN '"snapshot_missing"'::jsonb; END IF;
  SELECT * INTO saved FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.attempt_id, x.slot) = (s, target_attempt, target_slot);
  IF FOUND THEN
    IF saved.turn_digest = digest_now THEN
      RETURN jsonb_build_object('turnId', saved.turn_id, 'turnDigest', saved.turn_digest);
    END IF;
    RAISE EXCEPTION 'telegram_planning_turn_conflict' USING ERRCODE = '23505';
  END IF;
  -- A critic slot needs the sealed handoff and its exact request (commit 2); commit 1 prepares synthesis only.
  IF target_slot <> 'synthesis' AND NOT EXISTS (SELECT 1 FROM v2.telegram_planning_handoffs h
      WHERE (h.scope_id, h.attempt_id) = (s, target_attempt)
        AND h.critique_requests @> jsonb_build_array(jsonb_build_object('requestDigest', substr(target_slot, 10)))) THEN
    RETURN '"handoff_missing"'::jsonb;
  END IF;
  SELECT m.body->'claims' INTO claims FROM v2.telegram_planning_manifests m
    WHERE (m.environment_id, m.route_id, m.revision, m.manifest_digest) = (a.environment_id, a.route_id, a.manifest_revision, a.manifest_digest);
  launcher := claims#>(ARRAY['providerGrantPolicy', 'launchers', role_name]);
  SELECT b.grant_id, b.revision, b.revoke_epoch INTO business FROM v2.telegram_planning_attempt_grants b
    WHERE (b.scope_id, b.attempt_id, b.binding) = (s, target_attempt, business_binding);
  IF turn->>'version' IS DISTINCT FROM '1' OR turn->>'attemptId' IS DISTINCT FROM target_attempt
      OR turn->>'slot' IS DISTINCT FROM target_slot OR turn->>'turnId' IS DISTINCT FROM turn_key
      OR turn->>'role' IS DISTINCT FROM role_name
      OR turn->'claim' IS DISTINCT FROM jsonb_build_object('attemptId', a.attempt_id, 'planId', a.plan_id, 'grantId', a.grant_id,
        'grantSetDigest', target_set_digest)
      OR turn->'createCursor' IS DISTINCT FROM jsonb_build_object('lineage', a.create_lineage::text, 'sequence', a.create_sequence::bigint,
        'token', a.create_token::text)
      OR turn->'snapshot' IS DISTINCT FROM v2.telegram_planning_snapshot_spec(snap)
      OR turn->>'window' IS DISTINCT FROM claims#>>'{budget,windowId}'
      OR turn->'tool' IS DISTINCT FROM launcher
      OR turn->'businessGrant' IS DISTINCT FROM jsonb_build_object('grantId', business.grant_id, 'revision', business.revision::bigint,
        'revokeEpoch', business.revoke_epoch::bigint)
      OR turn#>>'{invocation,invocationId}' IS DISTINCT FROM invocation_key
      OR turn#>'{invocation,work}' IS DISTINCT FROM jsonb_build_object('kind', 'planning', 'planningWorkId', turn_key, 'goalId', a.goal_id::text)
      OR turn#>>'{invocation,billingAccountId}' IS DISTINCT FROM claims#>>'{budget,billingAccountId}'
      OR turn#>>'{invocation,costCenterId}' IS DISTINCT FROM claims#>>'{budget,costCenterId}'
      OR turn#>>'{invocation,agentRole}' IS DISTINCT FROM role_name
      OR turn#>'{invocation,scope}' IS DISTINCT FROM claims->'scope'
      OR (target_slot = 'synthesis') <> (turn->'requestDigest' IS NULL)
      OR (target_slot <> 'synthesis' AND turn->>'requestDigest' IS DISTINCT FROM substr(target_slot, 10)) THEN
    RAISE EXCEPTION 'telegram_planning_turn_binding' USING ERRCODE = '42501';
  END IF;
  INSERT INTO v2.telegram_planning_turns VALUES (s, target_attempt, target_slot, turn_key, invocation_key, role_name,
    claims#>>'{budget,windowId}', launcher->>'manifestId', launcher->>'manifestVersion', business.grant_id, snap.snapshot_digest,
    turn->>'requestDigest', turn, digest_now, date_trunc('milliseconds', clock_timestamp()))
  RETURNING * INTO saved;
  RETURN jsonb_build_object('turnId', saved.turn_id, 'turnDigest', saved.turn_digest);
END $$;
ALTER FUNCTION v2.prepare_telegram_planning_turn(text,text,text,text,text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.prepare_telegram_planning_turn(text,text,text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.prepare_telegram_planning_turn(text,text,text,text,text,jsonb) TO v2_app;

-- Start once: inside the worker's start transaction, after the reservation (usage + G3 window) and the registry
-- decision, CAS the turn into its one physical start under the create fence. Returns the remaining lease in
-- milliseconds, or NULL when the fence, window, reservation or time no longer allow a start. A second call for the
-- same turn never starts again.
CREATE FUNCTION v2.start_telegram_planning_turn(target_turn text, target_set_digest text, lease_key text, lease_ms integer,
  grant_expires_at timestamptz) RETURNS double precision
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  t v2.telegram_planning_turns;
  a v2.telegram_planning_attempts;
  window_end timestamptz;
  granted timestamptz := clock_timestamp();
  expires timestamptz;
BEGIN
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, t.attempt_id);
  IF (a.worker_actor::text, a.worker_principal::text) IS DISTINCT FROM (v2.setting('actor'), v2.setting('principal'))
      OR v2.setting('channel') IS DISTINCT FROM 'worker' OR v2.setting('role') IS DISTINCT FROM 'service'
      OR lease_ms NOT BETWEEN 1 AND 600000 THEN
    RETURN NULL;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('["telegram_planning_starts",' || to_json(s)::text || ','
    || to_json(target_turn)::text || ']', 0));
  IF EXISTS (SELECT 1 FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn)) THEN RETURN NULL; END IF;
  IF v2.telegram_planning_fence(a, target_set_digest) <> 'live' THEN RETURN NULL; END IF;
  SELECT w.ends_at INTO window_end FROM v2.reasoning_windows w JOIN v2.g3_reservations r USING (scope_id, window_id)
    WHERE (w.scope_id, w.window_id, r.invocation_id) = (s, t.window_id, t.invocation_id) AND w.lane = 'g3'
      AND granted >= w.starts_at AND granted < w.ends_at;
  IF window_end IS NULL THEN RETURN NULL; END IF;
  expires := LEAST(window_end, grant_expires_at, a.expires_at, granted + lease_ms * interval '1 millisecond');
  IF expires <= granted THEN RETURN NULL; END IF;
  INSERT INTO v2.telegram_planning_starts VALUES (s, target_turn, t.invocation_id, a.worker_actor, a.worker_principal, lease_key,
    granted, expires, 'pending', NULL, NULL, NULL);
  RETURN extract(epoch FROM (expires - granted)) * 1000;
END $$;
ALTER FUNCTION v2.start_telegram_planning_turn(text,text,text,integer,timestamptz) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.start_telegram_planning_turn(text,text,text,integer,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.start_telegram_planning_turn(text,text,text,integer,timestamptz) TO v2_app;

-- Dispatch fence and lease check of a started turn. `dispatch` moves pending -> dispatched exactly once, under the
-- create fence; a plain check only confirms the lease, window and reservation are still live. A revoke after the
-- start blocks dispatch and the next slot, never the settlement of an invocation that already started.
CREATE FUNCTION v2.check_telegram_planning_start(target_turn text, target_set_digest text, lease_key text, dispatch boolean)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  t v2.telegram_planning_turns;
  a v2.telegram_planning_attempts;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id, x.lease_id) = (s, target_turn, lease_key)
    AND (x.actor_id::text, x.principal_id::text) = (v2.setting('actor'), v2.setting('principal')) FOR UPDATE;
  IF NOT FOUND OR st.lease_expires_at <= clock_timestamp() OR st.observation IS NOT NULL
      OR st.dispatch_state <> (CASE WHEN dispatch THEN 'pending' ELSE st.dispatch_state END)
      OR st.dispatch_state = 'absent' THEN
    RETURN false;
  END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, t.attempt_id);
  IF v2.telegram_planning_fence(a, target_set_digest) <> 'live'
      OR NOT EXISTS (SELECT 1 FROM v2.reasoning_windows w JOIN v2.g3_reservations r USING (scope_id, window_id)
        WHERE (w.scope_id, w.window_id, r.invocation_id) = (s, t.window_id, t.invocation_id) AND w.lane = 'g3'
          AND clock_timestamp() >= w.starts_at AND clock_timestamp() < w.ends_at) THEN
    RETURN false;
  END IF;
  IF dispatch THEN
    UPDATE v2.telegram_planning_starts SET dispatch_state = 'dispatched' WHERE (scope_id, turn_id) = (s, target_turn);
  END IF;
  RETURN true;
END $$;
ALTER FUNCTION v2.check_telegram_planning_start(text,text,text,boolean) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.check_telegram_planning_start(text,text,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.check_telegram_planning_start(text,text,text,boolean) TO v2_app;

-- The receipt of a started turn: its one sealed observation (envelope digest), or 'absent' for a pending start whose
-- lease ran out before dispatch. No live check: an invocation that started may always record what it observed.
CREATE FUNCTION v2.record_telegram_planning_observation(target_turn text, envelope jsonb) RETURNS text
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
  IF jsonb_typeof(envelope) <> 'object' OR envelope->>'digest' !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'telegram_planning_observation_invalid' USING ERRCODE = '22023';
  END IF;
  IF st.observation IS NOT NULL THEN
    IF st.observation = envelope THEN RETURN 'recorded'; END IF;
    RAISE EXCEPTION 'telegram_planning_observation_conflict' USING ERRCODE = '23505';
  END IF;
  IF st.dispatch_state = 'absent' OR st.reconciliation IS NOT NULL THEN
    RAISE EXCEPTION 'telegram_planning_observation_conflict' USING ERRCODE = '23505';
  END IF;
  UPDATE v2.telegram_planning_starts SET observation = envelope WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN 'recorded';
END $$;
ALTER FUNCTION v2.record_telegram_planning_observation(text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_observation(text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_observation(text,jsonb) TO v2_app;

-- Reconciliation of a dispatched start whose lease ran out with no observation: the provider may have run, so it is
-- never settled as absent. The caller brings an independently verified stop proof (an evidence ref); the row is closed
-- once under the same row lock the observation takes, so a late observation after it conflicts and an observation
-- before it wins. Returns the state the caller settles from: 'observed', 'absent', 'in_progress' or 'reconciled'.
CREATE FUNCTION v2.reconcile_telegram_planning_start(target_turn text, proof jsonb) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
BEGIN
  IF jsonb_typeof(proof) IS DISTINCT FROM 'object' OR NOT proof ?& ARRAY['evidenceId', 'revision', 'digest']
      OR proof->>'digest' !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'telegram_planning_reconciliation_invalid' USING ERRCODE = '22023';
  END IF;
  IF NOT v2.owned(s, 'dispatch') OR v2.setting('channel') IS DISTINCT FROM 'worker' THEN
    RAISE EXCEPTION 'telegram_planning_reconciliation_denied' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn)
    AND (x.actor_id::text, x.principal_id::text) = (v2.setting('actor'), v2.setting('principal')) FOR UPDATE;
  IF NOT FOUND THEN RETURN 'unknown_turn'; END IF;
  IF st.observation IS NOT NULL THEN RETURN 'observed'; END IF;
  IF st.reconciliation IS NOT NULL THEN
    IF st.reconciliation = proof THEN RETURN 'reconciled'; END IF;
    RAISE EXCEPTION 'telegram_planning_reconciliation_conflict' USING ERRCODE = '23505';
  END IF;
  IF st.dispatch_state = 'absent' THEN RETURN 'absent'; END IF;
  IF st.lease_expires_at > clock_timestamp() THEN RETURN 'in_progress'; END IF;
  IF st.dispatch_state = 'pending' THEN
    UPDATE v2.telegram_planning_starts SET dispatch_state = 'absent' WHERE (scope_id, turn_id) = (s, target_turn);
    RETURN 'absent';
  END IF;
  UPDATE v2.telegram_planning_starts SET reconciliation = proof WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN 'reconciled';
END $$;
ALTER FUNCTION v2.reconcile_telegram_planning_start(text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.reconcile_telegram_planning_start(text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.reconcile_telegram_planning_start(text,jsonb) TO v2_app;

-- The planner's authorship of its sealed reply, once, after the verified settlement exists in the usage ledger.
CREATE FUNCTION v2.record_telegram_planning_author(target_turn text, author_body jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
BEGIN
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn)
    AND (x.actor_id::text, x.principal_id::text) = (v2.setting('actor'), v2.setting('principal')) FOR UPDATE;
  IF NOT FOUND OR st.observation IS NULL OR author_body->>'observationDigest' IS DISTINCT FROM st.observation->>'digest'
      OR author_body->>'invocationId' IS DISTINCT FROM st.invocation_id
      OR NOT EXISTS (SELECT 1 FROM v2.usage_ledger l WHERE (l.scope_id, l.invocation_id, l.kind) = (s, st.invocation_id, 'settlement')) THEN
    RETURN false;
  END IF;
  IF st.author IS NOT NULL THEN RETURN st.author = author_body; END IF;
  UPDATE v2.telegram_planning_starts SET author = author_body WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN true;
END $$;
ALTER FUNCTION v2.record_telegram_planning_author(text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_author(text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_author(text,jsonb) TO v2_app;

-- A registry allow row for `effect.preplan_read` bound to a claimed start (lease epoch 1) links to that start, like
-- the G5 pilot turns (0061/0062).
CREATE POLICY telegram_planning_starts_policy_link ON v2.telegram_planning_starts FOR SELECT TO v2_policy
  USING (scope_id = v2.selected_scope() AND (actor_id, principal_id) = (v2.setting('actor'), v2.setting('principal')));
CREATE OR REPLACE FUNCTION v2.check_policy_allow_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF (CASE NEW.binding_kind
    WHEN 'command' THEN NOT EXISTS (SELECT 1 FROM v2.inbox i
      WHERE (i.scope_id, i.goal_id, i.command_id, i.actor_id, i.principal_id) =
        (NEW.scope_id, NEW.goal_id, NEW.command_id, NEW.actor_id, NEW.principal_id))
    -- An attempt reconciled as absent never started, so reconcile needs only the attempt and lease.
    WHEN 'attempt' THEN NOT EXISTS (SELECT 1 FROM v2.delivery_attempts a
      WHERE (a.scope_id, a.attempt_id, a.lease_id, a.lease_epoch) =
        (NEW.scope_id, NEW.attempt_id, NEW.lease_id, NEW.lease_epoch)
        AND (a.started_at IS NOT NULL OR NEW.operation = 'effect.reconcile'))
      AND NOT (NEW.operation = 'effect.preplan_read' AND NEW.lease_epoch = 1 AND EXISTS (
        SELECT 1 FROM v2.pilot_planner_turns p WHERE (p.scope_id,p.invocation_id,p.lease_id,p.actor_id,p.principal_id) =
          (NEW.scope_id,NEW.attempt_id,NEW.lease_id,NEW.actor_id,NEW.principal_id)))
      AND NOT (NEW.operation = 'effect.preplan_read' AND NEW.lease_epoch = 1 AND EXISTS (
        SELECT 1 FROM v2.pilot_critic_turns p WHERE (p.scope_id,p.invocation_id,p.lease_id,p.actor_id,p.principal_id) =
          (NEW.scope_id,NEW.attempt_id,NEW.lease_id,NEW.actor_id,NEW.principal_id)))
      AND NOT (NEW.operation = 'effect.preplan_read' AND NEW.lease_epoch = 1 AND EXISTS (
        SELECT 1 FROM v2.telegram_planning_starts p WHERE (p.scope_id,p.invocation_id,p.lease_id,p.actor_id,p.principal_id) =
          (NEW.scope_id,NEW.attempt_id,NEW.lease_id,NEW.actor_id,NEW.principal_id)))
    WHEN 'legacy_attempt' THEN NOT EXISTS (SELECT 1 FROM v2.delivery_attempts a
      WHERE (a.scope_id, a.attempt_id) = (NEW.scope_id, NEW.attempt_id) AND a.lease_id IS NULL)
    WHEN 'invocation' THEN NOT EXISTS (SELECT 1 FROM v2.usage_reservations u
      WHERE (u.scope_id, u.invocation_id) = (NEW.scope_id, NEW.invocation_id))
    -- A revocation's allow row commits with the pending denial it authorized.
    WHEN 'policy_mutation' THEN NEW.operation = 'grant.revoke' AND NOT EXISTS (SELECT 1 FROM v2.recovery_gate r
      WHERE r.singleton AND r.pending->>'commandId' = NEW.command_id)
    ELSE false
  END) THEN
    RAISE EXCEPTION 'policy_allow_unlinked' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END $$;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
