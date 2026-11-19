CREATE TABLE v2.plan_critique_entries (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  plan_digest v2.digest NOT NULL,
  entry_id text NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, plan_digest, entry_id),
  FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals,
  CHECK (jsonb_typeof(body) = 'object')
);
CREATE UNIQUE INDEX plan_critique_fresh_session ON v2.plan_critique_entries (scope_id, (body->>'sessionId'))
  WHERE body->>'kind' = 'verdict';
CREATE UNIQUE INDEX plan_critique_invocation ON v2.plan_critique_entries (scope_id, (body->>'invocationId'))
  WHERE body->>'kind' = 'verdict';

ALTER TABLE v2.plan_critique_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.plan_critique_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY scoped_read ON v2.plan_critique_entries FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command'));
CREATE POLICY scoped_insert ON v2.plan_critique_entries FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id, 'command'));
GRANT SELECT, INSERT ON v2.plan_critique_entries TO v2_app;
