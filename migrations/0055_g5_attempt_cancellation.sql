CREATE POLICY g5_cancel_owner_claim ON v2.scheduler_claims FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'cli' AND v2.setting('purpose') = 'execution'
  AND EXISTS (SELECT 1 FROM v2.goals g
    WHERE (g.scope_id, g.goal_id, g.owner_actor, g.owner_id) =
      (scheduler_claims.scope_id, scheduler_claims.goal_id, v2.setting('actor'), v2.setting('principal')))
);

CREATE TABLE v2.g5_attempt_cancellations (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  claim_request_id v2.id NOT NULL,
  request_digest v2.digest NOT NULL,
  session_id v2.id NOT NULL,
  lease_id v2.id NOT NULL,
  lease_epoch v2.counter NOT NULL,
  command_id v2.id NOT NULL,
  disposition text NOT NULL CHECK (disposition IN ('cancelled', 'published', 'publish_recovery_required')),
  grant_id v2.id NOT NULL,
  grant_revision v2.counter NOT NULL,
  grant_epoch v2.counter NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, run_id, attempt_id),
  UNIQUE (scope_id, goal_id, command_id),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id) REFERENCES v2.scheduler_claims,
  FOREIGN KEY (scope_id, claim_request_id) REFERENCES v2.scheduler_claims(scope_id, request_id)
);

ALTER TABLE v2.g5_attempt_cancellations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_attempt_cancellations FORCE ROW LEVEL SECURITY;

CREATE POLICY g5_cancel_owner_read ON v2.g5_attempt_cancellations FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'cli' AND v2.setting('purpose') = 'execution'
  AND EXISTS (SELECT 1 FROM v2.scheduler_claims c
    WHERE (c.scope_id, c.goal_id, c.plan_id, c.task_id, c.request_id) =
      (g5_attempt_cancellations.scope_id, g5_attempt_cancellations.goal_id, g5_attempt_cancellations.plan_id,
       g5_attempt_cancellations.task_id, g5_attempt_cancellations.claim_request_id))
);

CREATE POLICY g5_cancel_worker_read ON v2.g5_attempt_cancellations FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'dispatch') AND v2.setting('role') = 'service'
  AND v2.setting('channel') = 'worker' AND v2.setting('purpose') = 'execution'
);

CREATE POLICY g5_cancel_owner_insert ON v2.g5_attempt_cancellations FOR INSERT TO v2_app WITH CHECK (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'cli' AND v2.setting('purpose') = 'execution'
  AND EXISTS (SELECT 1 FROM v2.scheduler_claims c
    WHERE (c.scope_id, c.goal_id, c.plan_id, c.task_id, c.request_id) =
      (g5_attempt_cancellations.scope_id, g5_attempt_cancellations.goal_id, g5_attempt_cancellations.plan_id,
       g5_attempt_cancellations.task_id, g5_attempt_cancellations.claim_request_id))
  AND EXISTS (SELECT 1 FROM v2.policy_caller_grants(scope_id, grant_id, grant_revision, grant_epoch,
    'goal', goal_id, 'goal.control.owner'))
);
GRANT SELECT, INSERT ON v2.g5_attempt_cancellations TO v2_app;

-- Legacy deliveries without a dispatch fence require recovery until readback proves an outcome.
ALTER TABLE v2.delivery_attempts ADD COLUMN g5_publish_fenced boolean NOT NULL DEFAULT false;

CREATE TABLE v2.g5_publish_dispatches (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  task_id v2.id NOT NULL,
  run_id v2.id NOT NULL,
  action_id v2.id NOT NULL,
  attempt_id v2.id NOT NULL,
  PRIMARY KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id),
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id) REFERENCES v2.delivery_attempts
);

ALTER TABLE v2.g5_publish_dispatches ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_publish_dispatches FORCE ROW LEVEL SECURITY;
CREATE POLICY g5_dispatch_read ON v2.g5_publish_dispatches FOR SELECT TO v2_app USING (
  v2.setting('purpose') = 'execution' AND (v2.owned(scope_id, 'dispatch') OR v2.owned(scope_id, 'command'))
);
CREATE POLICY g5_dispatch_write ON v2.g5_publish_dispatches FOR INSERT TO v2_app WITH CHECK (
  v2.owned(scope_id, 'dispatch') AND v2.setting('role') = 'service'
  AND v2.setting('channel') = 'worker' AND v2.setting('purpose') = 'execution'
  AND EXISTS (SELECT 1 FROM v2.delivery_attempts a
    WHERE (a.scope_id, a.goal_id, a.plan_id, a.task_id, a.run_id, a.action_id, a.attempt_id) =
      (g5_publish_dispatches.scope_id, g5_publish_dispatches.goal_id, g5_publish_dispatches.plan_id,
        g5_publish_dispatches.task_id, g5_publish_dispatches.run_id, g5_publish_dispatches.action_id,
        g5_publish_dispatches.attempt_id)
      AND a.body->>'kind' = 'g5_publish')
);
GRANT SELECT, INSERT ON v2.g5_publish_dispatches TO v2_app;
