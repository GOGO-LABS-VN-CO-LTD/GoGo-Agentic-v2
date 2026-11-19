CREATE TABLE v2.goals (
  scope_id text NOT NULL REFERENCES v2.scopes CHECK (v2.product_scope(scope_id)),
  goal_id v2.id NOT NULL,
  owner_id v2.id NOT NULL,
  owner_actor v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id),
  FOREIGN KEY (scope_id, owner_id, owner_actor) REFERENCES v2.memberships(scope_id, principal_id, actor_id),
  CHECK (v2.json_scope(body#>'{path,scope}') IS NOT DISTINCT FROM scope_id
    AND (body#>>'{path,goalId}') IS NOT DISTINCT FROM goal_id
    AND (body#>>'{owner,principalId}') IS NOT DISTINCT FROM owner_id
    AND (body#>>'{owner,actorId}') IS NOT DISTINCT FROM owner_actor)
);

CREATE TABLE v2.plan_versions (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  digest v2.digest NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id),
  UNIQUE (scope_id, goal_id, revision),
  UNIQUE (scope_id, goal_id, plan_id, digest),
  FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals,
  CHECK (v2.json_scope(body#>'{path,scope}') IS NOT DISTINCT FROM scope_id
    AND (body#>>'{path,goalId}') IS NOT DISTINCT FROM goal_id
    AND (body#>>'{path,planId}') IS NOT DISTINCT FROM plan_id
    AND ((body->>'revision')::bigint) IS NOT DISTINCT FROM revision)
);

CREATE TABLE v2.plan_tasks (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id),
  FOREIGN KEY (scope_id, goal_id, plan_id) REFERENCES v2.plan_versions
);

CREATE TABLE v2.goal_heads (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id,
  revision v2.counter NOT NULL DEFAULT 0,
  scope_epoch v2.counter NOT NULL,
  admission_open boolean NOT NULL DEFAULT false,
  sequence v2.counter NOT NULL DEFAULT 0,
  PRIMARY KEY (scope_id, goal_id),
  FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals,
  FOREIGN KEY (scope_id, goal_id, plan_id) REFERENCES v2.plan_versions
);

CREATE TABLE v2.executions (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, run_id),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id) REFERENCES v2.plan_tasks
);

CREATE TABLE v2.inbox (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  command_id v2.id NOT NULL,
  event_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  request_hash v2.digest NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, command_id),
  UNIQUE (scope_id, event_id),
  UNIQUE (scope_id, goal_id, command_id),
  FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals,
  FOREIGN KEY (scope_id, principal_id, actor_id) REFERENCES v2.memberships(scope_id, principal_id, actor_id)
);

CREATE TABLE v2.outbox (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL CHECK (sequence > 0),
  command_id v2.id NOT NULL,
  event_id v2.id NOT NULL,
  body jsonb NOT NULL CHECK (octet_length(body::text) <= 8192),
  delivered_at timestamptz,
  PRIMARY KEY (scope_id, goal_id, sequence),
  UNIQUE (scope_id, event_id),
  UNIQUE (scope_id, command_id),
  FOREIGN KEY (scope_id, goal_id, command_id) REFERENCES v2.inbox(scope_id, goal_id, command_id)
);
CREATE INDEX outbox_pending ON v2.outbox (scope_id, goal_id, sequence) WHERE delivered_at IS NULL;

CREATE TABLE v2.audit (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  command_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  purpose v2.id NOT NULL,
  correlation_id v2.id NOT NULL,
  event_kind text NOT NULL CHECK (event_kind IN ('goal_phase','approval','handoff','action','lease','finding','replan','usage')),
  reference_digest v2.digest NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  PRIMARY KEY (scope_id, goal_id, sequence),
  FOREIGN KEY (scope_id, goal_id, sequence) REFERENCES v2.outbox,
  FOREIGN KEY (scope_id, goal_id, command_id) REFERENCES v2.inbox(scope_id, goal_id, command_id),
  FOREIGN KEY (scope_id, principal_id, actor_id) REFERENCES v2.memberships(scope_id, principal_id, actor_id)
);

CREATE TABLE v2.approvals (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id,
  approval_id v2.id NOT NULL,
  callback_id v2.id NOT NULL,
  command_id v2.id NOT NULL,
  plan_digest v2.digest NOT NULL,
  decision_sequence v2.counter NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, approval_id),
  UNIQUE (scope_id, callback_id),
  UNIQUE (scope_id, command_id),
  UNIQUE (scope_id, goal_id, decision_sequence),
  FOREIGN KEY (scope_id, goal_id, decision_sequence) REFERENCES v2.outbox DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (scope_id, goal_id, plan_id, plan_digest) REFERENCES v2.plan_versions(scope_id, goal_id, plan_id, digest),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id) REFERENCES v2.plan_tasks,
  FOREIGN KEY (scope_id, goal_id, command_id) REFERENCES v2.inbox(scope_id, goal_id, command_id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE v2.replan_decisions (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  previous_approval_id v2.id NOT NULL,
  decision_id v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, decision_id),
  FOREIGN KEY (scope_id, goal_id, plan_id) REFERENCES v2.plan_versions,
  FOREIGN KEY (scope_id, goal_id, previous_approval_id) REFERENCES v2.approvals
);

CREATE TABLE v2.findings (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id,
  finding_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, finding_id, revision),
  FOREIGN KEY (scope_id, goal_id, plan_id) REFERENCES v2.plan_versions,
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id) REFERENCES v2.plan_tasks
);

CREATE TABLE v2.checkpoints (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id,
  checkpoint_id v2.id NOT NULL,
  scope_epoch v2.counter NOT NULL,
  graph_version v2.id NOT NULL,
  input_digest v2.digest NOT NULL,
  served_identity jsonb NOT NULL,
  artifact_brain_id v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, checkpoint_id),
  FOREIGN KEY (scope_id, goal_id, plan_id) REFERENCES v2.plan_versions,
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id) REFERENCES v2.plan_tasks,
  CHECK (jsonb_typeof(body->'evidence') IS NOT DISTINCT FROM 'array'
    AND ((body->'artifact') = 'null'::jsonb OR jsonb_typeof(body->'artifact') = 'object') IS TRUE)
);

CREATE TABLE v2.leases (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  worktree_id v2.id NOT NULL,
  lease_id v2.id NOT NULL,
  epoch v2.counter NOT NULL,
  scope_epoch v2.counter NOT NULL,
  state text NOT NULL CHECK (state IN ('held','stop_unconfirmed','released')),
  expires_at timestamptz NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, lease_id),
  UNIQUE (scope_id, goal_id, plan_id, task_id, run_id, lease_id),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, run_id) REFERENCES v2.executions
);
CREATE UNIQUE INDEX lease_active_worktree ON v2.leases (scope_id, worktree_id) WHERE state <> 'released';

CREATE TABLE v2.usage_reservations (
  scope_id text NOT NULL REFERENCES v2.scopes,
  invocation_id v2.id NOT NULL,
  brain_id v2.id,
  goal_id v2.id,
  plan_id v2.id,
  task_id v2.id,
  run_id v2.id,
  account_id v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, invocation_id),
  UNIQUE (scope_id, invocation_id, account_id),
  FOREIGN KEY (scope_id, brain_id) REFERENCES v2.brains,
  FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals,
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, run_id) REFERENCES v2.executions,
  CHECK ((plan_id IS NULL AND task_id IS NULL AND run_id IS NULL)
    OR (goal_id IS NOT NULL AND plan_id IS NOT NULL AND task_id IS NOT NULL AND run_id IS NOT NULL)),
  CHECK (v2.json_scope(body->'scope') IS NOT DISTINCT FROM scope_id
    AND (body->>'invocationId') IS NOT DISTINCT FROM invocation_id
    AND (body->>'billingAccountId') IS NOT DISTINCT FROM account_id)
);

CREATE TABLE v2.usage_ledger (
  scope_id text NOT NULL,
  invocation_id v2.id NOT NULL,
  account_id v2.id NOT NULL,
  record_id v2.id NOT NULL,
  kind text NOT NULL CHECK (kind IN ('reservation','settlement','task_link','adjustment')),
  provider_request_id v2.id,
  goal_id v2.id,
  plan_id v2.id,
  task_id v2.id,
  adjusts_id v2.id,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, invocation_id, record_id),
  FOREIGN KEY (scope_id, invocation_id, account_id) REFERENCES v2.usage_reservations(scope_id, invocation_id, account_id),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id) REFERENCES v2.plan_tasks,
  FOREIGN KEY (scope_id, invocation_id, adjusts_id) REFERENCES v2.usage_ledger,
  CHECK ((kind = 'task_link' AND goal_id IS NOT NULL AND plan_id IS NOT NULL AND task_id IS NOT NULL)
    OR (kind <> 'task_link' AND goal_id IS NULL AND plan_id IS NULL AND task_id IS NULL)),
  CHECK ((kind = 'adjustment') = (adjusts_id IS NOT NULL)),
  CHECK ((body->>'kind') IS NOT DISTINCT FROM kind AND (body->>'recordId') IS NOT DISTINCT FROM record_id
    AND (body->>'providerRequestId') IS NOT DISTINCT FROM provider_request_id)
);
CREATE UNIQUE INDEX usage_one_record_per_kind ON v2.usage_ledger (scope_id, invocation_id, kind)
  WHERE kind IN ('reservation','settlement','task_link');
-- Account IDs are server-owned billing identities and must be globally stable.
CREATE UNIQUE INDEX usage_one_provider_charge ON v2.usage_ledger (account_id, provider_request_id)
  WHERE kind = 'settlement' AND provider_request_id IS NOT NULL;

CREATE TABLE v2.action_intents (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  invocation_id v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, run_id) REFERENCES v2.executions,
  FOREIGN KEY (scope_id, invocation_id) REFERENCES v2.usage_reservations
);

CREATE TABLE v2.delivery_attempts (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  sequence v2.counter NOT NULL CHECK (sequence > 0),
  invocation_id v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id),
  UNIQUE (scope_id, goal_id, plan_id, task_id, run_id, action_id, sequence),
  UNIQUE (scope_id, invocation_id),
  FOREIGN KEY (scope_id, invocation_id) REFERENCES v2.usage_reservations,
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id) REFERENCES v2.action_intents
);

CREATE TABLE v2.effect_receipts (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  status text NOT NULL CHECK (status IN ('confirmed','unknown','absent','quarantined')),
  evidence_id v2.id NOT NULL,
  evidence_revision v2.counter NOT NULL,
  evidence_digest v2.digest NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id, sequence),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id) REFERENCES v2.delivery_attempts
);

CREATE TABLE v2.tool_manifests (
  scope_id text NOT NULL REFERENCES v2.scopes CHECK (v2.product_scope(scope_id)),
  manifest_id v2.id NOT NULL,
  manifest_version v2.id NOT NULL,
  digest v2.digest NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, manifest_id, manifest_version),
  CHECK (v2.json_scope(body->'workspace') IS NOT DISTINCT FROM scope_id
    AND (body->>'manifestId') IS NOT DISTINCT FROM manifest_id
    AND (body->>'manifestVersion') IS NOT DISTINCT FROM manifest_version)
);
CREATE TABLE v2.tool_enablement (
  scope_id text NOT NULL,
  manifest_id v2.id NOT NULL,
  manifest_version v2.id NOT NULL,
  enabled boolean NOT NULL,
  PRIMARY KEY (scope_id, manifest_id, manifest_version),
  FOREIGN KEY (scope_id, manifest_id, manifest_version) REFERENCES v2.tool_manifests
);

CREATE TABLE v2.execution_bindings (
  scope_id text NOT NULL REFERENCES v2.scopes CHECK (v2.product_scope(scope_id)),
  queue_id v2.id NOT NULL,
  credential_id v2.id NOT NULL,
  repository_id v2.id NOT NULL,
  worktree_id v2.id NOT NULL,
  lease_id v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, worktree_id, lease_id),
  CHECK (v2.json_scope(body->'scope') IS NOT DISTINCT FROM scope_id
    AND (body->>'worktreeId') IS NOT DISTINCT FROM worktree_id
    AND (body->>'leaseId') IS NOT DISTINCT FROM lease_id)
);

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['goals','goal_heads','plan_versions','plan_tasks','executions','inbox','outbox','audit',
    'approvals','replan_decisions','findings','checkpoints','leases','usage_reservations','usage_ledger','action_intents',
    'delivery_attempts','effect_receipts','tool_manifests','tool_enablement','execution_bindings'] LOOP
    EXECUTE format('ALTER TABLE v2.%I ENABLE ROW LEVEL SECURITY', relation);
    EXECUTE format('ALTER TABLE v2.%I FORCE ROW LEVEL SECURITY', relation);
  END LOOP;
  FOREACH relation IN ARRAY ARRAY['goals','goal_heads','plan_versions','plan_tasks','executions',
    'approvals','replan_decisions','findings','checkpoints','leases'] LOOP
    EXECUTE format('CREATE POLICY scoped_read ON v2.%I FOR SELECT TO v2_app USING (
      v2.owned(scope_id, ''goal_read'') OR v2.owned(scope_id, ''command'') OR v2.owned(scope_id, ''dispatch''))', relation);
    EXECUTE format('CREATE POLICY scoped_insert ON v2.%I FOR INSERT TO v2_app WITH CHECK (v2.owned(scope_id, ''command''))', relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_app', relation);
  END LOOP;
  FOREACH relation IN ARRAY ARRAY['tool_manifests','tool_enablement','execution_bindings'] LOOP
    EXECUTE format('CREATE POLICY scoped_read ON v2.%I FOR SELECT TO v2_app USING (
      v2.owned(scope_id, ''command'') OR v2.owned(scope_id, ''dispatch''))', relation);
    EXECUTE format('CREATE POLICY provision ON v2.%I TO v2_provision USING (true) WITH CHECK (true)', relation);
    EXECUTE format('GRANT SELECT ON v2.%I TO v2_app', relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_provision', relation);
  END LOOP;
  FOREACH relation IN ARRAY ARRAY['usage_reservations','usage_ledger'] LOOP
    EXECUTE format('CREATE POLICY scoped_read ON v2.%I FOR SELECT TO v2_app USING (
      v2.owned(scope_id, ''finance'') OR v2.owned(scope_id, ''dispatch''))', relation);
    EXECUTE format('CREATE POLICY scoped_insert ON v2.%I FOR INSERT TO v2_app WITH CHECK (v2.owned(scope_id, ''finance''))', relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_app', relation);
  END LOOP;
  FOREACH relation IN ARRAY ARRAY['action_intents','delivery_attempts','effect_receipts'] LOOP
    EXECUTE format('CREATE POLICY scoped_read ON v2.%I FOR SELECT TO v2_app USING (
      v2.owned(scope_id, ''dispatch'') OR v2.owned(scope_id, ''command''))', relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_app', relation);
  END LOOP;
END $$;

-- Checkpoints contain control metadata and exact artifact references. A resume must
-- still be able to dereference each input through the artifact's current RLS.
CREATE POLICY checkpoint_lineage_read ON v2.checkpoints AS RESTRICTIVE FOR SELECT TO v2_app USING (
  NOT EXISTS (
    SELECT 1 FROM (
      SELECT value AS ref FROM jsonb_array_elements(body->'evidence')
      UNION ALL SELECT body->'artifact' WHERE (body->'artifact') <> 'null'::jsonb
    ) AS refs
    WHERE NOT EXISTS (
      SELECT 1 FROM v2.artifacts a
      WHERE (a.scope_id,a.brain_id,a.evidence_id,a.revision::text,a.digest) =
        (checkpoints.scope_id,checkpoints.artifact_brain_id,refs.ref->>'evidenceId',refs.ref->>'revision',refs.ref->>'digest')
    )
  )
);

CREATE POLICY update_head ON v2.goal_heads FOR UPDATE TO v2_app
  USING (v2.owned(scope_id, 'command') OR v2.owned(scope_id, 'dispatch'))
  WITH CHECK (v2.owned(scope_id, 'command') OR v2.owned(scope_id, 'dispatch'));
GRANT UPDATE (plan_id, scope_epoch, admission_open, sequence, revision) ON v2.goal_heads TO v2_app;
-- FOR SHARE uses the UPDATE visibility predicate. Only command authority may write a lease.
CREATE POLICY update_lease ON v2.leases FOR UPDATE TO v2_app
  USING (v2.owned(scope_id, 'command') OR v2.owned(scope_id, 'dispatch'))
  WITH CHECK (v2.owned(scope_id, 'command'));
GRANT UPDATE (state, body) ON v2.leases TO v2_app;
GRANT UPDATE (enabled) ON v2.tool_enablement TO v2_provision;

CREATE POLICY inbox_read ON v2.inbox FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') AND actor_id = v2.setting('actor') AND principal_id = v2.setting('principal'));
CREATE POLICY inbox_append ON v2.inbox FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id, 'command') AND actor_id = v2.setting('actor') AND principal_id = v2.setting('principal'));
CREATE POLICY outbox_read ON v2.outbox FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') OR v2.owned(scope_id, 'jobs'));
CREATE POLICY outbox_append ON v2.outbox FOR INSERT TO v2_app WITH CHECK (v2.owned(scope_id, 'command'));
CREATE POLICY outbox_ack ON v2.outbox FOR UPDATE TO v2_app
  USING (v2.owned(scope_id, 'jobs')) WITH CHECK (v2.owned(scope_id, 'jobs'));
CREATE POLICY audit_read ON v2.audit FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'goal_read') OR v2.owned(scope_id, 'command'));
CREATE POLICY audit_append ON v2.audit FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id, 'command') AND actor_id = v2.setting('actor') AND principal_id = v2.setting('principal'));
CREATE POLICY intent_append ON v2.action_intents FOR INSERT TO v2_app WITH CHECK (v2.owned(scope_id, 'command'));
CREATE POLICY attempt_append ON v2.delivery_attempts FOR INSERT TO v2_app WITH CHECK (v2.owned(scope_id, 'dispatch'));
CREATE POLICY receipt_append ON v2.effect_receipts FOR INSERT TO v2_app WITH CHECK (v2.owned(scope_id, 'dispatch'));
GRANT SELECT, INSERT ON v2.inbox, v2.outbox, v2.audit TO v2_app;
GRANT UPDATE (delivered_at) ON v2.outbox TO v2_app;

-- Only scoped decision/dispatch code may check a specific bound grant, never list grants.
CREATE FUNCTION v2.control_grant(row_scope text, grant_key text, grant_revision bigint, grant_epoch bigint,
  actor text, principal text, resource_type text, resource_key text, requested_action text,
  purpose text, capability text, policy text, approval_goal text, approval_plan text, approval_task text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT (v2.owned(row_scope, 'command') OR v2.owned(row_scope, 'dispatch'))
    AND (EXISTS (SELECT 1 FROM v2.memberships m WHERE
      (m.scope_id, m.actor_id, m.principal_id) = (row_scope, actor, principal) AND m.active))
    AND v2.live_grant(row_scope, grant_key, grant_revision, grant_epoch, actor, principal, row_scope,
      resource_type, resource_key, requested_action, purpose, capability, policy, approval_goal, approval_plan, approval_task)
$$;
ALTER FUNCTION v2.control_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text) OWNER TO v2_policy;
GRANT EXECUTE ON FUNCTION v2.control_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text) TO v2_app;

-- Keep role/function checks stable for the lifetime of a broker transaction. Privileged
-- policy mutations take the same fence row exclusively before changing current authority.
CREATE FUNCTION v2.lock_policy_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
BEGIN
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  RETURN NULL;
END $$;
GRANT CREATE ON SCHEMA v2 TO v2_recovery;
ALTER FUNCTION v2.lock_policy_change() OWNER TO v2_recovery;
REVOKE CREATE ON SCHEMA v2 FROM v2_recovery;
REVOKE ALL ON FUNCTION v2.lock_policy_change() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_policy_change() TO v2_owner;

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['memberships','grant_epochs','grants','sources','documents',
    'source_acl','document_acl','artifact_documents','tool_enablement'] LOOP
    EXECUTE format('CREATE TRIGGER guard_policy_change BEFORE INSERT OR UPDATE OR DELETE ON v2.%I
      FOR EACH STATEMENT EXECUTE FUNCTION v2.lock_policy_change()', relation);
  END LOOP;
END $$;

CREATE TABLE v2.task_fences (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  decision_id v2.id NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, decision_id),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id) REFERENCES v2.plan_tasks,
  FOREIGN KEY (scope_id, goal_id, decision_id) REFERENCES v2.replan_decisions
);
ALTER TABLE v2.task_fences ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.task_fences FORCE ROW LEVEL SECURITY;
CREATE POLICY fence_read ON v2.task_fences FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'goal_read') OR v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'));
CREATE POLICY fence_append ON v2.task_fences FOR INSERT TO v2_app WITH CHECK (v2.owned(scope_id,'command'));
GRANT SELECT, INSERT ON v2.task_fences TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;

ALTER POLICY scoped_insert ON v2.approvals WITH CHECK (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
  AND body#>>'{owner,actorId}' = v2.setting('actor')
  AND body#>>'{owner,principalId}' = v2.setting('principal')
  AND EXISTS (SELECT 1 FROM v2.goals g
    WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
      (approvals.scope_id,approvals.goal_id,v2.setting('actor'),v2.setting('principal')))
);
ALTER TABLE v2.approvals ADD CHECK (
  v2.json_scope(body#>'{path,scope}') IS NOT DISTINCT FROM scope_id
  AND (body#>>'{path,goalId}') IS NOT DISTINCT FROM goal_id
  AND (body#>>'{path,planId}') IS NOT DISTINCT FROM plan_id
  AND (body->>'taskId') IS NOT DISTINCT FROM task_id
  AND (body->>'approvalId') IS NOT DISTINCT FROM approval_id
  AND (body->>'commandId') IS NOT DISTINCT FROM command_id
  AND (body->>'planDigest') IS NOT DISTINCT FROM plan_digest
  AND body->>'decision' IN ('approve','reject','answer')
);
ALTER TABLE v2.executions ADD CHECK (
  v2.json_scope(body#>'{path,scope}') IS NOT DISTINCT FROM scope_id
  AND (body#>>'{path,goalId}') IS NOT DISTINCT FROM goal_id
  AND (body#>>'{path,planId}') IS NOT DISTINCT FROM plan_id
  AND (body#>>'{path,taskId}') IS NOT DISTINCT FROM task_id
  AND (body#>>'{path,executionRunId}') IS NOT DISTINCT FROM run_id
);
ALTER TABLE v2.leases ADD CHECK (
  v2.json_scope(body#>'{path,scope}') IS NOT DISTINCT FROM scope_id
  AND (body#>>'{path,goalId}') IS NOT DISTINCT FROM goal_id
  AND (body#>>'{path,planId}') IS NOT DISTINCT FROM plan_id
  AND (body#>>'{path,taskId}') IS NOT DISTINCT FROM task_id
  AND (body#>>'{path,executionRunId}') IS NOT DISTINCT FROM run_id
  AND (body->>'leaseId') IS NOT DISTINCT FROM lease_id
  AND (body->>'worktreeId') IS NOT DISTINCT FROM worktree_id
  AND (body->>'state') IS NOT DISTINCT FROM state
  AND ((body->>'expiresAt')::timestamptz) IS NOT DISTINCT FROM expires_at
  AND ((body->>'epoch')::bigint) IS NOT DISTINCT FROM epoch
  AND ((body->>'scopeEpoch')::bigint) IS NOT DISTINCT FROM scope_epoch
);
ALTER TABLE v2.action_intents ADD CHECK (
  v2.json_scope(body#>'{path,scope}') IS NOT DISTINCT FROM scope_id
  AND (body#>>'{path,goalId}') IS NOT DISTINCT FROM goal_id
  AND (body#>>'{path,planId}') IS NOT DISTINCT FROM plan_id
  AND (body#>>'{path,taskId}') IS NOT DISTINCT FROM task_id
  AND (body#>>'{path,executionRunId}') IS NOT DISTINCT FROM run_id
  AND (body->>'logicalActionId') IS NOT DISTINCT FROM action_id
  AND (body->>'state') IS NOT DISTINCT FROM 'recorded'
);
ALTER TABLE v2.outbox ADD CHECK (
  v2.json_scope(body#>'{path,scope}') IS NOT DISTINCT FROM scope_id
  AND (body#>>'{path,goalId}') IS NOT DISTINCT FROM goal_id
  AND (body->>'eventId') IS NOT DISTINCT FROM event_id
  AND (body->>'commandId') IS NOT DISTINCT FROM command_id
  AND ((body->>'sequence')::bigint) IS NOT DISTINCT FROM sequence
);
