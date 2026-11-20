ALTER TABLE v2.outbox DROP CONSTRAINT outbox_delivery_channel_check;
ALTER TABLE v2.outbox ADD CHECK (delivery_channel IN ('events','reasoning-notice','workflow-notice','owner-review'));

ALTER POLICY scoped_read ON v2.plan_critique_entries USING (v2.owned(scope_id, 'command') OR v2.owned(scope_id, 'dispatch'));

CREATE TABLE v2.owner_reviews (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  review_id uuid NOT NULL,
  sequence v2.counter NOT NULL,
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
  PRIMARY KEY (scope_id, goal_id, review_id),
  FOREIGN KEY (scope_id, goal_id, sequence) REFERENCES v2.outbox DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE v2.owner_review_responses (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  review_id uuid NOT NULL,
  sequence v2.counter NOT NULL,
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
  PRIMARY KEY (scope_id, goal_id, review_id),
  FOREIGN KEY (scope_id, goal_id, review_id) REFERENCES v2.owner_reviews,
  FOREIGN KEY (scope_id, goal_id, sequence) REFERENCES v2.outbox DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE v2.owner_replan_requests (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  approval_id v2.id NOT NULL,
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
  PRIMARY KEY (scope_id, goal_id, approval_id),
  FOREIGN KEY (scope_id, goal_id, approval_id) REFERENCES v2.approvals
);

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['owner_reviews','owner_review_responses','owner_replan_requests'] LOOP
    EXECUTE format('ALTER TABLE v2.%I ENABLE ROW LEVEL SECURITY', relation);
    EXECUTE format('ALTER TABLE v2.%I FORCE ROW LEVEL SECURITY', relation);
    EXECUTE format('CREATE POLICY scoped_read ON v2.%I FOR SELECT TO v2_app USING (v2.owned(scope_id, %L))', relation, 'command');
    EXECUTE format($policy$CREATE POLICY scoped_insert ON v2.%1$I FOR INSERT TO v2_app WITH CHECK (
      v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
      AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
        (%1$I.scope_id,%1$I.goal_id,v2.setting('actor'),v2.setting('principal')))
    )$policy$, relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_app', relation);
  END LOOP;
END $$;
