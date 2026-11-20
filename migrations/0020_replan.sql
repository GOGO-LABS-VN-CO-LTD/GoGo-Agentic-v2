ALTER TABLE v2.replan_decisions ALTER COLUMN previous_approval_id DROP NOT NULL;

CREATE TABLE v2.replan_triggers (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  trigger_digest v2.digest NOT NULL,
  sequence v2.counter NOT NULL,
  escalated boolean NOT NULL,
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
  PRIMARY KEY (scope_id, goal_id, plan_id, trigger_digest),
  FOREIGN KEY (scope_id, goal_id, plan_id) REFERENCES v2.plan_versions,
  FOREIGN KEY (scope_id, goal_id, sequence) REFERENCES v2.outbox DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX replan_trigger_notice ON v2.replan_triggers (scope_id, goal_id, sequence);
CREATE UNIQUE INDEX replan_escalation ON v2.replan_triggers (scope_id, goal_id) WHERE escalated;

-- Preserve pending V2-011 rejections across an upgrade. The outbox already contains
-- the canonical approval reference issued by the authenticated command.
ALTER TABLE v2.approvals NO FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.owner_replan_requests NO FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.outbox NO FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.goal_heads NO FORCE ROW LEVEL SECURITY;
INSERT INTO v2.replan_triggers
SELECT a.scope_id, a.goal_id, a.plan_id, o.body#>>'{reference,digest}', a.decision_sequence, false,
  jsonb_build_object('kind', CASE a.body->>'decision' WHEN 'reject' THEN 'rejected_approval' ELSE 'owner_constraint' END,
    'path', a.body->'path', 'planDigest', a.plan_digest,
    'source', o.body->'reference', 'taskIds', '[]'::jsonb)
FROM v2.owner_replan_requests r
JOIN v2.approvals a USING (scope_id, goal_id, approval_id)
JOIN v2.goal_heads h USING (scope_id, goal_id, plan_id)
JOIN v2.outbox o ON (o.scope_id, o.goal_id, o.sequence) = (a.scope_id, a.goal_id, a.decision_sequence)
WHERE a.task_id IS NULL AND a.body->>'decision' IN ('reject','answer') AND o.body#>>'{reference,evidenceId}' = a.approval_id;
ALTER TABLE v2.goal_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.outbox FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.owner_replan_requests FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.approvals FORCE ROW LEVEL SECURITY;

ALTER TABLE v2.replan_triggers ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.replan_triggers FORCE ROW LEVEL SECURITY;
CREATE POLICY scoped_read ON v2.replan_triggers FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'));
CREATE POLICY scoped_insert ON v2.replan_triggers FOR INSERT TO v2_app WITH CHECK (v2.owned(scope_id,'command'));
GRANT SELECT, INSERT ON v2.replan_triggers TO v2_app;
