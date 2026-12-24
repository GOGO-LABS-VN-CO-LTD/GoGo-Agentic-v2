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
-- Lock the head before checking the current projection, the same order as the command path.
-- In READ COMMITTED the second statement observes review changes committed while waiting for the lock.
CREATE FUNCTION v2.current_telegram_feedback_review(target_scope text, target_goal text, target_review uuid,
  target_digest text, target_revision bigint, sender text) RETURNS boolean
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id) = (target_scope,target_goal) FOR SHARE;
  IF NOT FOUND OR NOT v2.lock_telegram_binding(v2.setting('telegram_feedback_binding'), target_scope, target_goal,
      v2.setting('telegram_bot'), v2.setting('telegram_chat'), v2.setting('telegram_topic'), sender, target_review::text) THEN
    RETURN false;
  END IF;
  RETURN EXISTS (SELECT 1 FROM v2.owner_reviews r JOIN v2.goal_heads h USING (scope_id,goal_id)
    JOIN v2.goals g USING (scope_id,goal_id)
    JOIN v2.plan_versions p USING (scope_id,goal_id,plan_id)
    WHERE (r.scope_id,r.goal_id,r.review_id,p.digest) = (target_scope,
        target_goal,target_review,target_digest)
      AND (g.owner_actor,g.owner_id,g.body->>'environmentId') =
        (v2.setting('actor'),v2.setting('principal'),v2.setting('environment'))
      AND r.body->>'reviewId' = r.review_id::text AND r.source_sequence IS NULL
      AND r.body->'telegram' = 'null'::jsonb AND r.body#>'{plan,taskId}' = 'null'::jsonb
      AND (r.body#>>'{owner,actorId}',r.body#>>'{owner,principalId}') = (g.owner_actor,g.owner_id)
      AND r.body->>'membershipEpoch' = v2.setting('epoch') AND r.body->>'scopeEpoch' = h.scope_epoch::text
      AND (r.body->>'expiresAt')::timestamptz > clock_timestamp()
      AND v2.json_scope(r.body#>'{plan,path,scope}') = target_scope
      AND r.body#>>'{plan,path,goalId}' = target_goal
      AND (r.body#>>'{plan,path,planId}',r.body#>>'{plan,revision}',r.body#>>'{plan,digest}',
           r.body#>>'{plan,confirmationDigest}') = (h.plan_id,p.revision::text,p.digest,p.digest)
      AND r.body->>'commandRevision' = target_revision::text
      AND target_revision <= h.revision
      AND NOT h.workflow_terminal_pending AND COALESCE(h.workflow_phase, '') NOT IN ('cancelling','cancelled','completed','abandoned')
      AND NOT EXISTS (SELECT 1 FROM v2.owner_review_responses s
        WHERE (s.scope_id,s.goal_id,s.review_id) = (r.scope_id,r.goal_id,r.review_id))
      AND NOT EXISTS (SELECT 1 FROM v2.outbox o WHERE (o.scope_id,o.goal_id) = (h.scope_id,h.goal_id)
        AND ((o.sequence > target_revision AND o.sequence <= h.revision AND o.body->>'kind' <> 'usage')
          OR (o.sequence > h.workflow_sequence AND o.workflow_control->>'kind' = 'cancel'))));
END $$;
REVOKE ALL ON FUNCTION v2.current_telegram_feedback_review(text,text,uuid,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.current_telegram_feedback_review(text,text,uuid,text,bigint,text) TO v2_app;

CREATE POLICY telegram_feedback_owner_append ON v2.telegram_review_feedback FOR INSERT TO v2_app WITH CHECK (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('purpose') = 'owner-review'
  AND encode(sha256(convert_to(sender_id, 'UTF8')), 'hex') = v2.setting('external_digest')
  AND EXISTS (SELECT 1 FROM v2.inbox i JOIN v2.policy_decisions d
    USING (scope_id,goal_id,command_id,actor_id,principal_id)
    WHERE (i.scope_id,i.goal_id,i.command_id,i.actor_id,i.principal_id) =
      (telegram_review_feedback.scope_id,telegram_review_feedback.goal_id,telegram_review_feedback.command_id,
        v2.setting('actor'),v2.setting('principal'))
      AND i.body->>'code' = 'feedback_recorded' AND i.body->>'receiptId' = i.event_id AND i.event_id = i.command_id
      AND i.body->>'decisionId' = d.decision_id AND d.correlation_id = i.command_id
      AND d.operation = 'telegram.command.goal-question' AND d.binding_kind = 'command' AND d.outcome = 'allow'
      AND (d.role,d.channel,d.session_id,d.environment_id,d.policy_digest) =
        ('owner','gogo_telegram',v2.setting('session'),v2.setting('environment'),v2.setting('policy'))
      AND EXISTS (SELECT 1 FROM v2.policy_caller_grants(d.scope_id, d.grant_id, d.grant_revision, d.grant_epoch,
        'goal', d.goal_id, d.operation)))
  AND v2.current_telegram_feedback_review(scope_id, goal_id, review_id, plan_digest, review_revision, sender_id)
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
