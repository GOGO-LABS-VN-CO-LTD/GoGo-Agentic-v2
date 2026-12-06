CREATE TABLE v2.request_bindings (
  environment_id v2.id NOT NULL,
  scope_id text NOT NULL,
  request_namespace v2.id NOT NULL,
  request_id v2.id NOT NULL,
  goal_id v2.id NOT NULL,
  create_command_id v2.id NOT NULL,
  PRIMARY KEY (environment_id, scope_id, request_namespace, request_id),
  UNIQUE (scope_id, goal_id),
  FOREIGN KEY (scope_id, goal_id, create_command_id) REFERENCES v2.inbox (scope_id, goal_id, command_id)
);

CREATE TABLE v2.request_revisions (
  environment_id v2.id NOT NULL,
  scope_id text NOT NULL,
  request_namespace v2.id NOT NULL,
  request_id v2.id NOT NULL,
  request_revision v2.counter NOT NULL CHECK (request_revision > 0),
  input_digest v2.digest NOT NULL,
  parent_digest v2.digest,
  command_id v2.id NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (environment_id, scope_id, request_namespace, request_id, request_revision),
  FOREIGN KEY (environment_id, scope_id, request_namespace, request_id) REFERENCES v2.request_bindings,
  CHECK ((request_revision = 1) = (parent_digest IS NULL))
);

ALTER TABLE v2.request_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.request_bindings FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.request_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.request_revisions FORCE ROW LEVEL SECURITY;

CREATE POLICY request_binding_read ON v2.request_bindings FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') OR v2.owned(scope_id, 'goal_read'));
CREATE POLICY request_binding_insert ON v2.request_bindings FOR INSERT TO v2_app WITH CHECK (
  v2.owned(scope_id, 'command') AND EXISTS (
    SELECT 1 FROM v2.goals g JOIN v2.inbox i USING (scope_id, goal_id)
    WHERE (g.scope_id, g.goal_id, i.command_id) =
      (request_bindings.scope_id, request_bindings.goal_id, request_bindings.create_command_id)
      AND g.body->>'environmentId' = request_bindings.environment_id
      AND i.body->>'sequence' = '1'
      AND g.owner_actor = v2.setting('actor') AND g.owner_id = v2.setting('principal')
  )
);
CREATE POLICY request_revision_read ON v2.request_revisions FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'command') AND EXISTS (
    SELECT 1 FROM v2.request_bindings b JOIN v2.goals g USING (scope_id, goal_id)
    WHERE (b.environment_id, b.scope_id, b.request_namespace, b.request_id) =
      (request_revisions.environment_id, request_revisions.scope_id, request_revisions.request_namespace, request_revisions.request_id)
      AND g.owner_actor = v2.setting('actor') AND g.owner_id = v2.setting('principal')
  )
);
CREATE POLICY request_revision_insert ON v2.request_revisions FOR INSERT TO v2_app WITH CHECK (
  v2.owned(scope_id, 'command') AND EXISTS (
    SELECT 1 FROM v2.request_bindings b JOIN v2.goals g USING (scope_id, goal_id)
    WHERE (b.environment_id, b.scope_id, b.request_namespace, b.request_id) =
      (request_revisions.environment_id, request_revisions.scope_id, request_revisions.request_namespace, request_revisions.request_id)
      AND g.owner_actor = v2.setting('actor') AND g.owner_id = v2.setting('principal')
  )
);

GRANT SELECT, INSERT ON v2.request_bindings, v2.request_revisions TO v2_app;

CREATE POLICY goal_cli_status_claim ON v2.scheduler_claims FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'goal_read') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'cli' AND v2.setting('purpose') = 'planning'
  AND EXISTS (SELECT 1 FROM v2.goals g
    WHERE (g.scope_id, g.goal_id, g.owner_actor, g.owner_id) =
      (scheduler_claims.scope_id, scheduler_claims.goal_id, v2.setting('actor'), v2.setting('principal')))
);
