CREATE FUNCTION v2.run_checkpoint_owner(target_scope text, target_goal text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2 AS $$
  SELECT v2.owned(target_scope, 'goal_read')
    AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'cli'
    AND v2.setting('purpose') = 'planning'
    AND EXISTS (
      SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id) = (target_scope,target_goal)
        AND (g.owner_actor,g.owner_id) = (v2.setting('actor'),v2.setting('principal'))
        AND g.body->>'environmentId' = v2.setting('environment')
    )
$$;
REVOKE ALL ON FUNCTION v2.run_checkpoint_owner(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.run_checkpoint_owner(text,text) TO v2_app;

CREATE TABLE v2.run_checkpoints (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL CHECK (sequence > 0),
  parent_sequence v2.counter GENERATED ALWAYS AS (NULLIF(sequence - 1, 0)) STORED,
  parent_digest v2.digest,
  manifest_digest v2.digest NOT NULL,
  schema_version integer NOT NULL CHECK (schema_version > 0),
  manifest jsonb NOT NULL,
  PRIMARY KEY (scope_id,goal_id,sequence),
  UNIQUE (scope_id,goal_id,manifest_digest),
  UNIQUE (scope_id,goal_id,sequence,manifest_digest),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals,
  FOREIGN KEY (scope_id,goal_id,parent_sequence,parent_digest)
    REFERENCES v2.run_checkpoints(scope_id,goal_id,sequence,manifest_digest),
  CHECK ((sequence = 1) = (parent_digest IS NULL)),
  CHECK (v2.json_scope(manifest#>'{goalPath,scope}') IS NOT DISTINCT FROM scope_id
    AND manifest#>>'{goalPath,goalId}' IS NOT DISTINCT FROM goal_id
    AND manifest->>'schemaVersion' IS NOT DISTINCT FROM schema_version::text
    AND manifest->>'sequence' IS NOT DISTINCT FROM sequence::text
    AND manifest->>'parentDigest' IS NOT DISTINCT FROM parent_digest)
);

-- Separate from the workflow outbox: checkpoint receipts cannot wake or advance a Goal.
CREATE TABLE v2.run_checkpoint_outbox (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  manifest_digest v2.digest NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  -- Captured from authoritative source rows in the checkpoint writer's snapshot.
  source_cutoff v2.digest NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id,goal_id,sequence),
  FOREIGN KEY (scope_id,goal_id,sequence,manifest_digest)
    REFERENCES v2.run_checkpoints(scope_id,goal_id,sequence,manifest_digest),
  FOREIGN KEY (scope_id,principal_id,actor_id) REFERENCES v2.memberships(scope_id,principal_id,actor_id)
);

ALTER TABLE v2.run_checkpoints ADD CONSTRAINT run_checkpoint_receipt_required
  FOREIGN KEY (scope_id,goal_id,sequence) REFERENCES v2.run_checkpoint_outbox
  DEFERRABLE INITIALLY DEFERRED;

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['run_checkpoints','run_checkpoint_outbox'] LOOP
    EXECUTE format('ALTER TABLE v2.%I ENABLE ROW LEVEL SECURITY', relation);
    EXECUTE format('ALTER TABLE v2.%I FORCE ROW LEVEL SECURITY', relation);
    EXECUTE format('CREATE POLICY checkpoint_read ON v2.%I FOR SELECT TO v2_app
      USING (v2.run_checkpoint_owner(scope_id,goal_id))', relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_app', relation);
  END LOOP;
  FOREACH relation IN ARRAY ARRAY['pilot_planning_envelopes','pilot_planner_turns','pilot_critique_runs',
    'pilot_critic_turns','usage_reservations','scheduler_claims','action_intents','delivery_attempts','effect_receipts'] LOOP
    EXECUTE format('CREATE POLICY checkpoint_source_read ON v2.%I FOR SELECT TO v2_app
      USING (v2.run_checkpoint_owner(scope_id,goal_id))', relation);
  END LOOP;
END $$;

CREATE POLICY checkpoint_insert ON v2.run_checkpoints FOR INSERT TO v2_app
  WITH CHECK (v2.run_checkpoint_owner(scope_id,goal_id) AND v2.owned(scope_id,'command'));
CREATE POLICY checkpoint_outbox_insert ON v2.run_checkpoint_outbox FOR INSERT TO v2_app
  WITH CHECK (v2.run_checkpoint_owner(scope_id,goal_id) AND v2.owned(scope_id,'command')
    AND (actor_id,principal_id) = (v2.setting('actor'),v2.setting('principal')));

CREATE POLICY checkpoint_create_read ON v2.inbox FOR SELECT TO v2_app
  USING (v2.run_checkpoint_owner(scope_id,goal_id)
    AND (actor_id,principal_id) = (v2.setting('actor'),v2.setting('principal')) AND body->>'sequence' = '1');

CREATE POLICY checkpoint_request_revision_read ON v2.request_revisions FOR SELECT TO v2_app
  USING (EXISTS (
    SELECT 1 FROM v2.request_bindings b
    WHERE (b.environment_id,b.scope_id,b.request_namespace,b.request_id) =
      (request_revisions.environment_id,request_revisions.scope_id,request_revisions.request_namespace,request_revisions.request_id)
      AND v2.run_checkpoint_owner(b.scope_id,b.goal_id)
  ));

CREATE POLICY checkpoint_usage_read ON v2.usage_ledger FOR SELECT TO v2_app
  USING (EXISTS (
    SELECT 1 FROM v2.usage_reservations r WHERE (r.scope_id,r.invocation_id) = (usage_ledger.scope_id,usage_ledger.invocation_id)
      AND v2.run_checkpoint_owner(r.scope_id,r.goal_id)
  ));

CREATE POLICY checkpoint_budget_read ON v2.g3_reservations FOR SELECT TO v2_app
  USING (EXISTS (
    SELECT 1 FROM v2.usage_reservations r WHERE (r.scope_id,r.invocation_id) = (g3_reservations.scope_id,g3_reservations.invocation_id)
      AND v2.run_checkpoint_owner(r.scope_id,r.goal_id)
  ));

CREATE POLICY checkpoint_verdict_read ON v2.plan_critique_entries FOR SELECT TO v2_app
  USING (attested AND body->>'kind' = 'verdict' AND v2.run_checkpoint_owner(scope_id,goal_id));
