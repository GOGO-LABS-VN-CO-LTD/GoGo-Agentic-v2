ALTER TABLE v2.owner_reviews ADD COLUMN source_sequence v2.counter;
ALTER TABLE v2.owner_reviews ADD FOREIGN KEY (scope_id,goal_id,source_sequence) REFERENCES v2.outbox;
CREATE UNIQUE INDEX owner_review_source ON v2.owner_reviews (scope_id,goal_id,source_sequence);

CREATE TABLE v2.owner_run_requirements (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  approval_id v2.id NOT NULL,
  PRIMARY KEY (scope_id,goal_id,approval_id),
  FOREIGN KEY (scope_id,goal_id,approval_id) REFERENCES v2.approvals
);

CREATE TABLE v2.replan_resolutions (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  trigger_digest v2.digest NOT NULL,
  decision text NOT NULL CHECK (decision IN ('repair','end')),
  sequence v2.counter NOT NULL,
  PRIMARY KEY (scope_id,goal_id,plan_id,trigger_digest),
  FOREIGN KEY (scope_id,goal_id,plan_id,trigger_digest) REFERENCES v2.replan_triggers,
  FOREIGN KEY (scope_id,goal_id,sequence) REFERENCES v2.outbox DEFERRABLE INITIALLY DEFERRED
);
DROP INDEX v2.replan_escalation;
CREATE INDEX replan_escalation_history ON v2.replan_triggers (scope_id,goal_id,sequence DESC) WHERE escalated;

CREATE TABLE v2.owner_question_answers (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  review_id uuid NOT NULL,
  sequence v2.counter NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id,goal_id,review_id),
  FOREIGN KEY (scope_id,goal_id,review_id) REFERENCES v2.owner_review_responses,
  FOREIGN KEY (scope_id,goal_id,sequence) REFERENCES v2.outbox DEFERRABLE INITIALLY DEFERRED
);

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['owner_run_requirements','replan_resolutions','owner_question_answers'] LOOP
    EXECUTE format('ALTER TABLE v2.%I ENABLE ROW LEVEL SECURITY', relation);
    EXECUTE format('ALTER TABLE v2.%I FORCE ROW LEVEL SECURITY', relation);
    EXECUTE format('CREATE POLICY scoped_read ON v2.%I FOR SELECT TO v2_app USING (v2.owned(scope_id, %L))', relation, 'command');
    EXECUTE format($policy$CREATE POLICY scoped_insert ON v2.%1$I FOR INSERT TO v2_app WITH CHECK (
      v2.owned(scope_id, 'command') AND (
        %2$L = 'owner_question_answers'
        OR (%2$L <> 'owner_question_answers' AND v2.setting('role') = 'owner'
          AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
            (%1$I.scope_id,%1$I.goal_id,v2.setting('actor'),v2.setting('principal'))))
      )
    )$policy$, relation, relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_app', relation);
  END LOOP;
END $$;
