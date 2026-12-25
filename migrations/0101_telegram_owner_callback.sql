-- Issues #12/#356 (decision 2026-12-22): the Owner approves, rejects, requests changes to and confirms the Run of a
-- whole plan with a Telegram button. Only the versioned `telegram-callback-v1` registry, used by a policy that opts in,
-- registers the Telegram write `owner_review.respond_telegram`; every earlier policy keeps its pinned registry and digest.

-- The SQL operation facts gain the Telegram write, so a caller grant for it resolves to action `respond` on the
-- whole-plan approval. Every earlier row is unchanged.
CREATE OR REPLACE FUNCTION v2.policy_operation(operation_id text)
RETURNS TABLE (action text, privilege text, resource_kinds text[], shared_read boolean)
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT o.action, o.privilege, o.resource_kinds, o.shared_read FROM (VALUES
    ('goal.create', 'create', 'command', ARRAY['goal'], false),
    ('goal.read', 'read', 'goal_read', ARRAY['goal'], false),
    ('goal.redrive', 'control', 'command', ARRAY['goal'], false),
    ('goal.control.owner', 'control', 'command', ARRAY['goal'], false),
    ('goal.control.worker', 'control', 'command', ARRAY['goal'], false),
    ('plan.publish', 'publish', 'command', ARRAY['plan'], false),
    ('plan.decide', 'approve', 'command', ARRAY['approval'], false),
    ('plan.decide.reject', 'reject', 'command', ARRAY['approval'], false),
    ('plan.decide.answer', 'answer', 'command', ARRAY['approval'], false),
    ('owner_review.open', 'open', 'command', ARRAY['approval'], false),
    ('owner_review.respond', 'respond', 'command', ARRAY['approval'], false),
    ('plan.answer', 'answer', 'command', ARRAY['plan'], false),
    ('replan.resolve_exhaustion', 'resolve', 'command', ARRAY['plan'], false),
    ('replan.apply', 'apply_replan', 'command', ARRAY['plan'], false),
    ('replan.record_evidence', 'record', 'command', ARRAY['plan'], false),
    ('replan.record_owner_evidence', 'record', 'command', ARRAY['plan'], false),
    ('reasoning.checkpoint', 'checkpoint', 'command', ARRAY['goal'], false),
    ('reasoning.notice', 'record', 'command', ARRAY['goal'], false),
    ('usage.append', 'append', 'finance', ARRAY['usage'], false),
    ('effect.dispatch', 'dispatch', 'dispatch', ARRAY['tool','repository','task'], false),
    ('effect.preplan_read', 'read', 'dispatch', ARRAY['tool','repository'], false),
    ('effect.reconcile', 'read', 'dispatch', ARRAY['task'], false),
    ('evidence.read', 'read', 'read', ARRAY['brain','source','document','memory'], true),
    ('evidence.export', 'export', 'export', ARRAY['brain','source','document','memory'], true),
    ('scope.read', 'read', 'goal_read', ARRAY['organization','personal_domain','workspace','product'], false),
    ('agent.use', 'use', 'dispatch', ARRAY['agent'], false),
    ('connector.read', 'read', 'read', ARRAY['tool'], false),
    ('cli.read', 'read', 'read', ARRAY['tool'], false),
    ('repository.read', 'read', 'read', ARRAY['repository'], false),
    ('model.dispatch', 'dispatch', 'dispatch', ARRAY['tool'], false),
    ('handoff.send', 'send', 'command', ARRAY['task'], false),
    ('handoff.accept', 'accept', 'command', ARRAY['task'], false),
    ('handoff.reassign', 'reassign', 'command', ARRAY['task'], false),
    ('handoff.complete', 'complete', 'command', ARRAY['task'], false),
    ('objection.close', 'close', 'command', ARRAY['task'], false),
    ('grant.delegate', 'delegate', 'command', ARRAY['agent','task','tool','brain','source','document','memory'], false),
    ('telegram.command.goal-status', 'read', 'goal_read', ARRAY['goal'], false),
    ('telegram.command.goal-review', 'open', 'command', ARRAY['goal'], false),
    ('telegram.command.goal-review-node', 'open', 'command', ARRAY['goal'], false),
    ('telegram.command.goal-repair', 'resolve', 'command', ARRAY['goal'], false),
    ('telegram.command.goal-end', 'resolve', 'command', ARRAY['goal'], false),
    ('telegram.command.goal-approve', 'approve', 'command', ARRAY['goal'], false),
    ('telegram.command.goal-reject', 'reject', 'command', ARRAY['goal'], false),
    ('telegram.command.goal-request-changes', 'request_changes', 'command', ARRAY['goal'], false),
    ('telegram.command.goal-question', 'question', 'command', ARRAY['goal'], false),
    ('telegram.command.goal-answer', 'answer', 'command', ARRAY['goal'], false),
    ('telegram.command.goal-run', 'run', 'command', ARRAY['goal'], false),
    ('owner_review.respond_telegram', 'respond', 'command', ARRAY['approval'], false)
  ) AS o(operation, action, privilege, resource_kinds, shared_read)
  WHERE o.operation = operation_id
$$;

-- The Telegram write terminates at the respond_owner_review receipt. The caller holds a `respond` grant on the
-- current whole-plan approval of a Goal it owns in this deployment, on the Telegram channel. The command is the one
-- update the poll operator recorded as received (`telegram_update_received`), and the gate of the action that update
-- names allowed it first under the same correlation.
CREATE FUNCTION v2.record_telegram_respond_allow(receipt jsonb, binding jsonb, grant_ref jsonb, update_ref jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  -- The domain command carries its own correlation id; the receipt binds to its command id.
  IF (binding->>'kind' = 'command' AND binding->>'commandId' IS NOT NULL AND binding->>'goalId' IS NOT NULL
      AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
      AND v2.setting('purpose') = 'owner-review' AND v2.binding('command')) IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_not_authorized' USING ERRCODE = '42501';
  END IF;
  IF v2.telegram_action_received(binding, update_ref) IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_update_unreceived' USING ERRCODE = '42501';
  END IF;
  IF (grant_ref->>'scopeId' = v2.selected_scope()
      AND EXISTS (SELECT 1 FROM v2.goals g JOIN v2.goal_heads h USING (scope_id,goal_id)
        WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
          (v2.selected_scope(),binding->>'goalId',v2.setting('actor'),v2.setting('principal'))
          AND g.body->>'environmentId' = v2.setting('environment') AND h.plan_id IS NOT NULL
          AND EXISTS (SELECT 1 FROM v2.policy_caller_grants(v2.selected_scope(), grant_ref->>'grantId',
            (grant_ref->>'revision')::bigint, (grant_ref->>'revokeEpoch')::bigint,
            'approval', h.plan_id, 'owner_review.respond_telegram')))) IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_grant_invalid' USING ERRCODE = '42501';
  END IF;
  PERFORM v2.append_policy_decision(receipt, 'owner_review.respond_telegram', 'allow', 'allow', binding, grant_ref);
END $$;
REVOKE ALL ON FUNCTION v2.record_telegram_respond_allow(jsonb,jsonb,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_respond_allow(jsonb,jsonb,jsonb,jsonb) TO v2_app;

-- A Request changes click opens one ForceReply prompt and terminates at its inbox receipt. The click is a received
-- update for a request_changes button, as for the Telegram write above.
CREATE FUNCTION v2.record_telegram_prompt_allow(receipt jsonb, binding jsonb, grant_ref jsonb, update_ref jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF (binding->>'kind' = 'command' AND binding->>'commandId' = receipt->>'correlationId'
      AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
      AND v2.setting('purpose') = 'owner-review' AND v2.binding('command')) IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_not_authorized' USING ERRCODE = '42501';
  END IF;
  IF update_ref->>'kind' IS DISTINCT FROM 'request_changes' OR update_ref->>'textDigest' IS NOT NULL
      OR v2.telegram_action_received(binding, update_ref) IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_update_unreceived' USING ERRCODE = '42501';
  END IF;
  IF (grant_ref->>'scopeId' = v2.selected_scope()
      AND EXISTS (SELECT 1 FROM v2.policy_caller_grants(v2.selected_scope(), grant_ref->>'grantId',
        (grant_ref->>'revision')::bigint, (grant_ref->>'revokeEpoch')::bigint,
        'goal', binding->>'goalId', 'telegram.command.goal-request-changes'))
      AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
        (v2.selected_scope(),binding->>'goalId',v2.setting('actor'),v2.setting('principal'))
        AND g.body->>'environmentId' = v2.setting('environment'))) IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_grant_invalid' USING ERRCODE = '42501';
  END IF;
  PERFORM v2.append_policy_decision(receipt, 'telegram.command.goal-request-changes', 'allow', 'allow', binding, grant_ref);
END $$;
REVOKE ALL ON FUNCTION v2.record_telegram_prompt_allow(jsonb,jsonb,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_prompt_allow(jsonb,jsonb,jsonb,jsonb) TO v2_app;

-- One prompt per ticket: the click consumes the right to open it once. The prompt carries no text. It completes only
-- when the same Owner replies to the exact message Telegram acknowledged for it, and dies with its ticket.
CREATE TABLE v2.telegram_change_prompts (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  command_id v2.id NOT NULL,
  review_id uuid NOT NULL,
  token text NOT NULL CHECK (token ~ '^[A-Za-z0-9_-]{22}$'),
  binding_id v2.id NOT NULL REFERENCES v2.telegram_bindings (binding_id),
  sender_id text NOT NULL CHECK (sender_id ~ '^[1-9][0-9]{0,19}$'),
  plan_digest v2.digest NOT NULL,
  review_revision v2.counter NOT NULL,
  opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, command_id),
  UNIQUE (scope_id, goal_id, review_id),
  FOREIGN KEY (scope_id, goal_id, command_id) REFERENCES v2.inbox (scope_id, goal_id, command_id),
  FOREIGN KEY (scope_id, goal_id, review_id) REFERENCES v2.owner_reviews (scope_id, goal_id, review_id)
);
ALTER TABLE v2.telegram_change_prompts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_change_prompts FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_prompt_owner_read ON v2.telegram_change_prompts FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
  AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
    (telegram_change_prompts.scope_id,telegram_change_prompts.goal_id,v2.setting('actor'),v2.setting('principal')))
);
CREATE POLICY telegram_prompt_route_read ON v2.telegram_change_prompts FOR SELECT TO v2_policy USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
);

-- The ticket is open, unconsumed, bound to this exact Telegram session and address, still names the current plan
-- revision and digest, and carries a request_changes button with this token. Lock the head first, then the binding.
CREATE FUNCTION v2.current_telegram_prompt_review(target_scope text, target_goal text, target_review uuid, target_token text,
  target_binding text, target_digest text, target_revision bigint, sender text) RETURNS boolean
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id) = (target_scope,target_goal) FOR SHARE;
  IF NOT FOUND OR NOT v2.lock_telegram_binding(target_binding, target_scope, target_goal, v2.setting('telegram_bot'),
      v2.setting('telegram_chat'), v2.setting('telegram_topic'), sender, v2.setting('telegram_review_ref')) THEN
    RETURN false;
  END IF;
  RETURN EXISTS (SELECT 1 FROM v2.owner_reviews r JOIN v2.goal_heads h USING (scope_id,goal_id)
    JOIN v2.goals g USING (scope_id,goal_id)
    JOIN v2.plan_versions p USING (scope_id,goal_id,plan_id)
    WHERE (r.scope_id,r.goal_id,r.review_id,p.digest) = (target_scope,target_goal,target_review,target_digest)
      AND (g.owner_actor,g.owner_id,g.body->>'environmentId') =
        (v2.setting('actor'),v2.setting('principal'),v2.setting('environment'))
      AND r.body->>'reviewId' = r.review_id::text AND r.body#>'{plan,taskId}' = 'null'::jsonb
      AND r.body->'telegram' = jsonb_build_object('botId', v2.setting('telegram_bot'), 'chatId', v2.setting('telegram_chat'),
        'topicId', v2.setting('telegram_topic'), 'userId', sender)
      AND r.body->>'sessionId' = v2.setting('session')
      AND (r.body#>>'{owner,actorId}',r.body#>>'{owner,principalId}') = (g.owner_actor,g.owner_id)
      AND r.body->>'membershipEpoch' = v2.setting('epoch') AND r.body->>'scopeEpoch' = h.scope_epoch::text
      AND (r.body->>'expiresAt')::timestamptz > clock_timestamp()
      AND v2.json_scope(r.body#>'{plan,path,scope}') = target_scope AND r.body#>>'{plan,path,goalId}' = target_goal
      AND (r.body#>>'{plan,path,planId}',r.body#>>'{plan,revision}',r.body#>>'{plan,digest}',
           r.body#>>'{plan,confirmationDigest}') = (h.plan_id,p.revision::text,p.digest,p.digest)
      AND EXISTS (SELECT 1 FROM jsonb_array_elements(r.body->'buttons') b
        WHERE b->>'kind' = 'request_changes' AND b->>'token' = target_token)
      AND r.body->>'commandRevision' = target_revision::text AND target_revision <= h.revision
      AND NOT h.workflow_terminal_pending AND COALESCE(h.workflow_phase, '') NOT IN ('cancelling','cancelled','completed','abandoned')
      AND NOT EXISTS (SELECT 1 FROM v2.owner_review_responses s
        WHERE (s.scope_id,s.goal_id,s.review_id) = (r.scope_id,r.goal_id,r.review_id))
      AND NOT EXISTS (SELECT 1 FROM v2.outbox o WHERE (o.scope_id,o.goal_id) = (h.scope_id,h.goal_id)
        AND ((o.sequence > target_revision AND o.sequence <= h.revision AND o.body->>'kind' <> 'usage')
          OR (o.sequence > h.workflow_sequence AND o.workflow_control->>'kind' = 'cancel'))));
END $$;
REVOKE ALL ON FUNCTION v2.current_telegram_prompt_review(text,text,uuid,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.current_telegram_prompt_review(text,text,uuid,text,text,text,bigint,text) TO v2_app;

CREATE POLICY telegram_prompt_owner_append ON v2.telegram_change_prompts FOR INSERT TO v2_app WITH CHECK (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('purpose') = 'owner-review'
  AND encode(sha256(convert_to(sender_id, 'UTF8')), 'hex') = v2.setting('external_digest')
  AND EXISTS (SELECT 1 FROM v2.inbox i JOIN v2.policy_decisions d
    USING (scope_id,goal_id,command_id,actor_id,principal_id)
    WHERE (i.scope_id,i.goal_id,i.command_id,i.actor_id,i.principal_id) =
      (telegram_change_prompts.scope_id,telegram_change_prompts.goal_id,telegram_change_prompts.command_id,
        v2.setting('actor'),v2.setting('principal'))
      AND i.body->>'code' = 'change_prompt_opened' AND i.body->>'receiptId' = i.event_id AND i.event_id = i.command_id
      AND i.body->>'decisionId' = d.decision_id AND d.correlation_id = i.command_id
      AND d.operation = 'telegram.command.goal-request-changes' AND d.binding_kind = 'command' AND d.outcome = 'allow'
      AND (d.role,d.channel,d.session_id,d.environment_id,d.policy_digest) =
        ('owner','gogo_telegram',v2.setting('session'),v2.setting('environment'),v2.setting('policy'))
      AND EXISTS (SELECT 1 FROM v2.policy_caller_grants(d.scope_id, d.grant_id, d.grant_revision, d.grant_epoch,
        'goal', d.goal_id, d.operation)))
  AND v2.current_telegram_prompt_review(scope_id, goal_id, review_id, token, binding_id, plan_digest, review_revision, sender_id)
);
GRANT SELECT, INSERT ON v2.telegram_change_prompts TO v2_app;
GRANT SELECT ON v2.telegram_change_prompts TO v2_policy;

-- The Topic outbox carries the prompt. Its payload is built here, never by the caller: fixed text and a ForceReply.
-- The prompt mentions nobody, so it is not `selective`; only the reply from the sender who opened it is accepted.
ALTER TABLE v2.telegram_outbox DROP CONSTRAINT telegram_outbox_kind_check;
ALTER TABLE v2.telegram_outbox ADD CONSTRAINT telegram_outbox_kind_check
  CHECK (kind IN ('plan_ready','status','pr_verified','completion','change_prompt'));
ALTER TABLE v2.telegram_outbox DROP CONSTRAINT telegram_outbox_payload_check;
ALTER TABLE v2.telegram_outbox ADD CONSTRAINT telegram_outbox_payload_check
  CHECK (jsonb_typeof(payload) = 'object' AND (payload - 'text' - 'reply_markup') = '{}'::jsonb
    AND jsonb_typeof(payload->'text') = 'string' AND char_length(payload->>'text') BETWEEN 1 AND 4096
    AND (NOT payload ? 'reply_markup' OR jsonb_typeof(payload->'reply_markup'->'inline_keyboard') = 'array'
      OR (kind = 'change_prompt' AND payload->'reply_markup' = '{"force_reply": true}'::jsonb)));

CREATE FUNCTION v2.enqueue_telegram_change_prompt(p_binding text, p_scope text, p_goal text, p_chat text, p_topic text,
  p_sender text, p_ref text, p_event text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  queued bigint;
  prompt v2.telegram_change_prompts%ROWTYPE;
BEGIN
  IF NOT v2.telegram_outbox_route(p_binding, p_scope, p_goal, p_chat, p_topic, p_sender, p_ref) THEN RETURN NULL; END IF;
  SELECT * INTO prompt FROM v2.telegram_change_prompts c
    WHERE (c.scope_id,c.goal_id,c.command_id,c.binding_id,c.sender_id) = (p_scope,p_goal,p_event,p_binding,p_sender);
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT o.sequence INTO queued FROM v2.telegram_outbox o
  WHERE (o.scope_id,o.goal_id,o.binding_id,o.event_id,o.kind) = (p_scope,p_goal,p_binding,p_event,'change_prompt');
  IF FOUND THEN RETURN queued; END IF;
  INSERT INTO v2.telegram_outbox (scope_id,goal_id,sequence,binding_id,environment_id,bot_id,chat_id,topic_id,event_id,kind,payload)
  SELECT p_scope, p_goal, COALESCE(max(o.sequence), 0) + 1, p_binding, v2.setting('environment'), v2.setting('telegram_bot'),
    p_chat, p_topic, p_event, 'change_prompt', jsonb_build_object(
      'text', 'Reply to this message with the changes you request for review ' || prompt.review_id::text || '.',
      'reply_markup', '{"force_reply": true}'::jsonb)
  FROM v2.telegram_outbox o WHERE (o.scope_id,o.goal_id) = (p_scope,p_goal)
  RETURNING sequence INTO queued;
  RETURN queued;
END $$;

-- The prompt a reply completes: the change_prompt row Telegram acknowledged with exactly this message id, on this
-- binding, chat and Topic, opened by this sender. Any other message id names no prompt.
CREATE FUNCTION v2.telegram_change_prompt_for_reply(p_binding text, p_scope text, p_goal text, p_chat text, p_topic text,
  p_sender text, p_ref text, p_message bigint) RETURNS TABLE (command_id text, review_id uuid, token text,
  plan_digest text, review_revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF p_message IS NULL OR p_message <= 0
      OR NOT v2.telegram_outbox_route(p_binding, p_scope, p_goal, p_chat, p_topic, p_sender, p_ref) THEN RETURN; END IF;
  RETURN QUERY SELECT c.command_id::text, c.review_id, c.token, c.plan_digest::text, c.review_revision::bigint
    FROM v2.telegram_outbox o JOIN v2.telegram_change_prompts c
      ON (c.scope_id,c.goal_id,c.command_id,c.binding_id) = (o.scope_id,o.goal_id,o.event_id,o.binding_id)
    WHERE (o.scope_id,o.goal_id,o.binding_id,o.chat_id,o.topic_id) = (p_scope,p_goal,p_binding,p_chat,p_topic)
      AND o.kind = 'change_prompt' AND o.state = 'sent' AND o.message_id = p_message AND c.sender_id = p_sender;
END $$;

GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.enqueue_telegram_change_prompt(text,text,text,text,text,text,text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_change_prompt_for_reply(text,text,text,text,text,text,text,bigint) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.enqueue_telegram_change_prompt(text,text,text,text,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_change_prompt_for_reply(text,text,text,text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.enqueue_telegram_change_prompt(text,text,text,text,text,text,text,text) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.telegram_change_prompt_for_reply(text,text,text,text,text,text,text,bigint) TO v2_app;

-- F-01: the poll operator records each callback and each Topic reply it fetched from getUpdates before anything is
-- dispatched, in its own transaction, while the lane's cursor has not passed the update. Only the operator writes
-- here. The Owner principal that executes the decision cannot insert a row, so a poll update it did not receive grants
-- nothing. The payload is kept only as digests: the callback data, or the reply text plus the message it answers.
CREATE TABLE v2.telegram_received_updates (
  bot_id v2.id NOT NULL,
  generation v2.counter NOT NULL,
  update_id v2.counter NOT NULL,
  scope_id text NOT NULL,
  epoch v2.counter NOT NULL,
  command_id v2.id NOT NULL,
  sender_id text NOT NULL CHECK (sender_id ~ '^[1-9][0-9]{0,19}$'),
  chat_id text NOT NULL CHECK (chat_id ~ '^-?[1-9][0-9]{0,19}$'),
  topic_id text NOT NULL CHECK (topic_id ~ '^[1-9][0-9]{0,19}$'),
  kind text NOT NULL CHECK (kind IN ('callback','reply')),
  data_digest v2.digest,
  reply_to bigint CHECK (reply_to > 0),
  text_digest v2.digest,
  received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (bot_id, generation, update_id),
  UNIQUE (scope_id, command_id),
  FOREIGN KEY (bot_id, scope_id) REFERENCES v2.telegram_polls (bot_id, scope_id),
  CHECK ((kind = 'callback' AND data_digest IS NOT NULL AND reply_to IS NULL AND text_digest IS NULL)
    OR (kind = 'reply' AND data_digest IS NULL AND reply_to IS NOT NULL AND text_digest IS NOT NULL))
);
ALTER TABLE v2.telegram_received_updates ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_received_updates FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_received_operator_read ON v2.telegram_received_updates FOR SELECT TO v2_app
  USING (v2.telegram_poll_operator(scope_id, bot_id));
CREATE POLICY telegram_received_operator_append ON v2.telegram_received_updates FOR INSERT TO v2_app WITH CHECK (
  v2.telegram_poll_operator(scope_id, bot_id)
  AND EXISTS (SELECT 1 FROM v2.telegram_polls p WHERE (p.bot_id,p.scope_id,p.generation,p.epoch,p.state) =
    (telegram_received_updates.bot_id,telegram_received_updates.scope_id,telegram_received_updates.generation,
      telegram_received_updates.epoch,'ready')
    AND p.next_offset <= telegram_received_updates.update_id)
);
GRANT SELECT, INSERT ON v2.telegram_received_updates TO v2_app;

-- The checks below run as the definer, inside the Owner's decision transaction. Each read is limited to the
-- Owner's own Telegram rows in the selected scope.
CREATE POLICY telegram_received_owner_check ON v2.telegram_received_updates FOR SELECT TO v2_owner USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
  AND bot_id = v2.setting('telegram_bot')
);
-- owner_reviews is FORCE RLS with v2_app policies only (0019); the definer below reads the Owner's own tickets in the
-- selected scope, under the same Telegram Owner session conditions as the rows beside it.
CREATE POLICY telegram_review_owner_check ON v2.owner_reviews FOR SELECT TO v2_owner USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
  AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id) =
    (owner_reviews.scope_id,owner_reviews.goal_id,v2.setting('actor'),v2.setting('principal')))
);
CREATE POLICY telegram_prompt_owner_check ON v2.telegram_change_prompts FOR SELECT TO v2_owner USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
);
CREATE POLICY telegram_outbox_owner_check ON v2.telegram_outbox FOR SELECT TO v2_owner USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
  AND bot_id = v2.setting('telegram_bot') AND environment_id = v2.setting('environment')
);
CREATE POLICY telegram_action_gate_check ON v2.policy_decisions FOR SELECT TO v2_owner USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
  AND outcome = 'allow' AND binding_kind = 'read' AND operation IN ('telegram.command.goal-approve',
    'telegram.command.goal-reject', 'telegram.command.goal-request-changes', 'telegram.command.goal-run')
);

-- The update was received by the poll operator for this sender, under this command id, and names this decision:
-- a click carries the callback data of a button of that kind on a whole-plan ticket issued to the sender's Topic;
-- a reply carries this text and answers the acknowledged prompt message of that ticket.
CREATE FUNCTION v2.telegram_update_received(p_command text, p_goal text, p_generation bigint, p_update bigint,
  p_review uuid, p_kind text, p_text_digest text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
    AND p_kind IN ('approve','reject','request_changes','run') AND EXISTS (
    SELECT 1 FROM v2.telegram_received_updates u
    WHERE (u.bot_id,u.generation,u.update_id,u.scope_id,u.command_id) =
        (v2.setting('telegram_bot'),p_generation,p_update,v2.selected_scope(),p_command)
      AND encode(sha256(convert_to(u.sender_id, 'UTF8')), 'hex') = v2.setting('external_digest')
      AND EXISTS (SELECT 1 FROM v2.owner_reviews r
        WHERE (r.scope_id,r.goal_id) = (u.scope_id,p_goal) AND (p_review IS NULL OR r.review_id = p_review)
          AND r.body#>'{plan,taskId}' = 'null'::jsonb
          AND r.body->'telegram' = jsonb_build_object('botId', u.bot_id, 'chatId', u.chat_id, 'topicId', u.topic_id,
            'userId', u.sender_id)
          AND CASE u.kind
            WHEN 'callback' THEN p_review IS NOT NULL AND p_text_digest IS NULL
              AND EXISTS (SELECT 1 FROM jsonb_array_elements(r.body->'buttons') b WHERE b->>'kind' = p_kind
                AND u.data_digest = encode(sha256(convert_to(r.review_id::text || '.' || (b->>'token'), 'UTF8')), 'hex'))
            WHEN 'reply' THEN p_kind = 'request_changes' AND u.text_digest = p_text_digest
              AND EXISTS (SELECT 1 FROM v2.telegram_outbox o JOIN v2.telegram_change_prompts c
                  ON (c.scope_id,c.goal_id,c.command_id,c.binding_id) = (o.scope_id,o.goal_id,o.event_id,o.binding_id)
                WHERE (o.scope_id,o.goal_id,o.bot_id,o.chat_id,o.topic_id) = (u.scope_id,p_goal,u.bot_id,u.chat_id,u.topic_id)
                  AND o.kind = 'change_prompt' AND o.state = 'sent' AND o.message_id = u.reply_to
                  AND (c.review_id,c.sender_id) = (r.review_id,u.sender_id))
            ELSE false END))
$$;
REVOKE ALL ON FUNCTION v2.telegram_update_received(text,text,bigint,bigint,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_update_received(text,text,bigint,bigint,uuid,text,text) TO v2_app;

-- A Telegram write or prompt also needs the allow of the gate for the action its update names, recorded by the same
-- Owner session under this deployment's policy with the command id as correlation.
CREATE FUNCTION v2.telegram_action_received(binding jsonb, update_ref jsonb) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT jsonb_typeof(update_ref) = 'object'
    AND v2.telegram_update_received(binding->>'commandId', binding->>'goalId', (update_ref->>'generation')::bigint,
      (update_ref->>'updateId')::bigint, (update_ref->>'reviewId')::uuid, update_ref->>'kind', update_ref->>'textDigest')
    AND EXISTS (SELECT 1 FROM v2.policy_decisions d
      WHERE (d.scope_id,d.correlation_id,d.operation,d.outcome,d.binding_kind) = (v2.selected_scope(), binding->>'commandId',
          'telegram.command.goal-' || replace(update_ref->>'kind', '_', '-'), 'allow', 'read')
        AND (d.actor_id,d.principal_id,d.role,d.channel,d.session_id,d.environment_id,d.policy_digest) =
          (v2.setting('actor'),v2.setting('principal'),'owner','gogo_telegram',v2.setting('session'),
            v2.setting('environment'),v2.setting('policy')))
$$;
REVOKE ALL ON FUNCTION v2.telegram_action_received(jsonb,jsonb) FROM PUBLIC;
