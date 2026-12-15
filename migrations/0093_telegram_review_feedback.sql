-- Keep text separate from the command receipt for deletion 30 days after task completion.
CREATE TABLE v2.telegram_review_feedback (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  command_id v2.id NOT NULL,
  review_id uuid NOT NULL,
  plan_digest v2.digest NOT NULL,
  review_revision v2.counter NOT NULL,
  sender_id text NOT NULL CHECK (sender_id ~ '^[1-9][0-9]{0,19}$'),
  subtype text NOT NULL CHECK (subtype IN ('question','change_suggestion')),
  note_text text NOT NULL CHECK (char_length(note_text) BETWEEN 1 AND 4096 AND btrim(note_text) <> ''),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, command_id),
  FOREIGN KEY (scope_id, goal_id, command_id) REFERENCES v2.inbox (scope_id, goal_id, command_id),
  FOREIGN KEY (scope_id, goal_id, review_id) REFERENCES v2.owner_reviews (scope_id, goal_id, review_id)
);

CREATE INDEX telegram_feedback_review ON v2.telegram_review_feedback (scope_id, goal_id, review_id, recorded_at);
ALTER TABLE v2.telegram_review_feedback ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_review_feedback FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_feedback_owner_read ON v2.telegram_review_feedback FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
  AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
    (telegram_review_feedback.scope_id,telegram_review_feedback.goal_id,v2.setting('actor'),v2.setting('principal')))
);
CREATE POLICY telegram_feedback_owner_append ON v2.telegram_review_feedback FOR INSERT TO v2_app WITH CHECK (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('purpose') = 'owner-review'
  AND EXISTS (SELECT 1 FROM v2.inbox i
    WHERE (i.scope_id,i.goal_id,i.command_id,i.actor_id,i.principal_id) =
      (telegram_review_feedback.scope_id,telegram_review_feedback.goal_id,telegram_review_feedback.command_id,
        v2.setting('actor'),v2.setting('principal'))
      AND i.body->>'code' = 'feedback_recorded')
  AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
    (telegram_review_feedback.scope_id,telegram_review_feedback.goal_id,v2.setting('actor'),v2.setting('principal')))
);
GRANT SELECT, INSERT ON v2.telegram_review_feedback TO v2_app;

-- Feedback terminates at its inbox receipt. Keep the existing read-binding
-- checks for Telegram commands that front other domain operations.
CREATE FUNCTION v2.record_telegram_feedback_allow(receipt jsonb, binding jsonb, grant_ref jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF (binding->>'kind' = 'command' AND binding->>'commandId' = receipt->>'correlationId'
      AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
      AND v2.setting('purpose') = 'owner-review' AND v2.binding('command')) IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_not_authorized' USING ERRCODE = '42501';
  END IF;
  IF (grant_ref->>'scopeId' = v2.selected_scope()
      AND EXISTS (SELECT 1 FROM v2.policy_caller_grants(v2.selected_scope(), grant_ref->>'grantId',
        (grant_ref->>'revision')::bigint, (grant_ref->>'revokeEpoch')::bigint,
        'goal', binding->>'goalId', 'telegram.command.goal-question'))
      AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
        (v2.selected_scope(),binding->>'goalId',v2.setting('actor'),v2.setting('principal'))
        AND g.body->>'environmentId' = v2.setting('environment'))) IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_grant_invalid' USING ERRCODE = '42501';
  END IF;
  PERFORM v2.append_policy_decision(receipt, 'telegram.command.goal-question', 'allow', 'allow', binding, grant_ref);
END $$;
REVOKE ALL ON FUNCTION v2.record_telegram_feedback_allow(jsonb,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_feedback_allow(jsonb,jsonb,jsonb) TO v2_app;
