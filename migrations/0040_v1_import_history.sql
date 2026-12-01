CREATE TABLE v2.v1_import_history (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  watermark text NOT NULL CHECK (watermark ~ '^[0-9a-f]{40}$'),
  source_goal_id v2.id NOT NULL,
  receipt jsonb NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, watermark, source_goal_id),
  FOREIGN KEY (scope_id, goal_id, plan_id) REFERENCES v2.plan_versions
);

ALTER TABLE v2.v1_import_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.v1_import_history FORCE ROW LEVEL SECURITY;

CREATE POLICY v1_import_history_read ON v2.v1_import_history FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'goal_read') OR v2.owned(scope_id, 'command')
);
GRANT SELECT ON v2.v1_import_history TO v2_app;
