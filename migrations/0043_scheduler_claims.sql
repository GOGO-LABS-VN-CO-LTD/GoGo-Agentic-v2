CREATE TABLE v2.scheduler_turns (
  scope_id text PRIMARY KEY REFERENCES v2.scopes CHECK (v2.product_scope(scope_id)),
  last_goal_id v2.id,
  FOREIGN KEY (scope_id, last_goal_id) REFERENCES v2.goals
);

CREATE TABLE v2.scheduler_claims (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  plan_digest v2.digest NOT NULL,
  scope_epoch v2.counter NOT NULL,
  approval_id v2.id NOT NULL,
  request_id v2.id NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id),
  UNIQUE (scope_id, request_id),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id) REFERENCES v2.plan_tasks,
  FOREIGN KEY (scope_id, goal_id, plan_id, plan_digest) REFERENCES v2.plan_versions(scope_id, goal_id, plan_id, digest),
  FOREIGN KEY (scope_id, goal_id, approval_id) REFERENCES v2.approvals
);

ALTER TABLE v2.scheduler_turns ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.scheduler_turns FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.scheduler_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.scheduler_claims FORCE ROW LEVEL SECURITY;

CREATE POLICY scheduler_dispatch ON v2.scheduler_turns TO v2_app
  USING (v2.owned(scope_id,'dispatch') AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker');
CREATE POLICY scheduler_dispatch ON v2.scheduler_claims TO v2_app
  USING (v2.owned(scope_id,'dispatch') AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker');
GRANT SELECT, INSERT, UPDATE (last_goal_id) ON v2.scheduler_turns TO v2_app;
GRANT SELECT, INSERT ON v2.scheduler_claims TO v2_app;
