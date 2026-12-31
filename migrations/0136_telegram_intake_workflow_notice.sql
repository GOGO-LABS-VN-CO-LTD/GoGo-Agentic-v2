-- I6d 5c-2a (#574, tgp1b-i6d5c-shape.md "5c-2" notice row): the durable receiver of a workflow block notice for an
-- intake Goal. 0098 lets only an Owner session enqueue `plan_ready` on a review binding; an intake Goal's Topic has an
-- intake binding (no review ref, 0100) and the notice comes from the control worker's notice relay, not from the Owner.
-- This adds one narrow producer and one sender path, both fenced to the intake binding:
--   * the producer (the control worker's relay, purpose `jobs`) enqueues one `status` row for exactly one committed
--     workflow notice of this environment's Goal, to the Goal's active intake binding and its route Owner, with text
--     built here from the stored notice code. A retry of the same event finds its own row.
--   * the sender (the poll operator under the bot's poll lease) drains `status` rows of its own bot in Goal sequence,
--     claiming a row before the request leaves the process and recording the message ID only on a confirmed send.
--     The operator is the one commissioned for this (environment, Product, bot), not any poll operator of the Product.
-- No other caller and no other kind gains access: `enqueue_telegram_outbox` still refuses every kind but plan_ready.

-- The producer: a service worker of this Product on its notice relay purpose (the purpose deliverNotice claims under).
CREATE FUNCTION v2.telegram_notice_producer(row_scope text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.owned(row_scope, 'jobs') AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker'
    AND v2.setting('purpose') = 'jobs'
$$;

-- The source row: the committed outbox event the relay delivers on the workflow-notice channel (store.ts
-- pendingNoticeGoals/deliverNotice: `recoveryDelivery`), and the reasoning notice that marks a reconciliation notice.
GRANT SELECT (event_id, delivery_channel, body) ON v2.outbox TO v2_policy;
CREATE POLICY telegram_workflow_notice_source ON v2.outbox FOR SELECT TO v2_policy
  USING (v2.telegram_notice_producer(scope_id));
GRANT SELECT (scope_id, goal_id, event_id, code) ON v2.reasoning_notices TO v2_policy;
CREATE POLICY telegram_workflow_notice_reasoning ON v2.reasoning_notices FOR SELECT TO v2_policy
  USING (v2.telegram_notice_producer(scope_id));

-- The producer sees this Product's rows (one sender sequence per Goal across kinds) and inserts only pending `status`
-- rows on an intake binding. The sender reads its own bot's rows and moves only `status` rows on an intake binding.
CREATE POLICY telegram_outbox_notice_producer_read ON v2.telegram_outbox FOR SELECT TO v2_policy
  USING (environment_id = v2.setting('environment') AND v2.telegram_notice_producer(scope_id));
CREATE POLICY telegram_outbox_notice_producer_append ON v2.telegram_outbox FOR INSERT TO v2_policy
  WITH CHECK (environment_id = v2.setting('environment') AND v2.telegram_notice_producer(scope_id) AND kind = 'status'
    AND state = 'pending' AND binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$');
GRANT EXECUTE ON FUNCTION v2.telegram_poll_operator(text,text) TO v2_policy;

-- The sender: the poll operator of the bot bound to this session, authenticated by the external identity commissioned
-- for exactly this (environment, Product, bot): `telegram-poll-` + the canonical digest of {botId, environmentId, scope}
-- (telegram-production-config.ts telegramPollOperator), with its identity binding active at the session's epoch. A
-- poll operator resolved for another bot of the Product never acts on this bot's rows.
CREATE FUNCTION v2.telegram_notice_sender(row_scope text, row_bot text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.telegram_poll_operator(row_scope, row_bot)
    AND v2.setting('external_digest') = encode(sha256(convert_to('telegram-poll-' || encode(sha256(convert_to('{"botId":'
      || to_json(row_bot)::text || ',"environmentId":' || to_json(v2.setting('environment'))::text || ',"scope":'
      || to_json(row_scope)::text || '}', 'UTF8')), 'hex'), 'UTF8')), 'hex')
    AND EXISTS (SELECT 1 FROM v2.identity_bindings i
      WHERE (i.channel, i.external_digest, i.scope_id, i.principal_id, i.actor_id) = ('worker', v2.setting('external_digest'), row_scope,
        v2.setting('principal'), v2.setting('actor')) AND i.active AND i.epoch::text = v2.setting('epoch'))
$$;
CREATE POLICY telegram_outbox_notice_sender_read ON v2.telegram_outbox FOR SELECT TO v2_policy
  USING (environment_id = v2.setting('environment') AND v2.telegram_notice_sender(scope_id, bot_id));
CREATE POLICY telegram_outbox_notice_sender_write ON v2.telegram_outbox FOR UPDATE TO v2_policy
  USING (environment_id = v2.setting('environment') AND v2.telegram_notice_sender(scope_id, bot_id) AND kind = 'status'
    AND binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$')
  WITH CHECK (environment_id = v2.setting('environment') AND v2.telegram_notice_sender(scope_id, bot_id) AND kind = 'status'
    AND binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$');

-- The Goal's own active intake binding (0100 derives its ID from the Goal), whose single allowed user is the active
-- route's Owner on the same environment, bot, chat and Product. Both halves are held until the caller commits: every
-- route of the binding's chat is fenced first with the shared form of 0114's route write-side key (a revoke or an
-- Owner change of the route takes it exclusively), then route, Owner and binding are read again under it and the
-- binding row is locked for share (a binding revoke waits). A writer that committed first is seen; one that comes
-- later waits for the enqueue or the dispatch check in flight to commit.
CREATE FUNCTION v2.telegram_intake_notice_binding(p_scope text, p_goal text)
RETURNS TABLE (binding_id text, bot_id text, chat_id text, topic_id text)
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  fenced record;
  locked_routes text[] := '{}';
  binding text := 'g5-telegram-intake-goal-' || encode(sha256(convert_to(p_scope || chr(10) || p_goal, 'UTF8')), 'hex');
BEGIN
  FOR fenced IN SELECT DISTINCT r.environment_id, r.route_id FROM v2.telegram_bindings b JOIN v2.telegram_intake_routes r
      ON (r.environment_id, r.bot_id, r.chat_id, r.scope_id) = (b.environment_id, b.bot_id, b.chat_id, b.scope_id)
    WHERE b.binding_id = binding AND b.environment_id = v2.setting('environment') ORDER BY r.route_id LOOP
    PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-manifest:' || fenced.environment_id || ':'
      || fenced.route_id, 0));
    locked_routes := array_append(locked_routes, fenced.route_id::text);
  END LOOP;
  RETURN QUERY SELECT b.binding_id::text, b.bot_id, b.chat_id, b.topic_id
  FROM v2.telegram_bindings b JOIN v2.telegram_intake_routes r
    ON (r.environment_id, r.bot_id, r.chat_id, r.scope_id) = (b.environment_id, b.bot_id, b.chat_id, b.scope_id) AND r.active
  WHERE b.binding_id = binding AND b.active AND b.review_ref IS NULL AND b.environment_id = v2.setting('environment')
    AND r.route_id = ANY (locked_routes)
    AND (b.scope_id, b.goal_id) = (p_scope, p_goal) AND b.allowed_user_ids = ARRAY[r.owner_user_id]
  FOR SHARE OF b;
END $$;

-- The notice code the relay derives from the event (store.ts deliverNotice): the event's reference names a block
-- reason, or the notice is a reasoning reconciliation notice. Kept equal to `blockReasons` (protocol.ts) by a test.
CREATE FUNCTION v2.telegram_notice_code(reference text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT CASE WHEN reference = ANY (ARRAY['GOAL_PLAN_REVIEW_REQUIRED', 'GOAL_SCHEMA_MISMATCH', 'GOAL_INVALID_INPUT',
    'GOAL_AUTHORITY_REVOKED', 'GOAL_UNSUPPORTED_REASONING_HISTORY', 'GOAL_REASONING_FENCED', 'GOAL_PERMANENT_FAILURE',
    'GOAL_RETRY_BUDGET_EXHAUSTED', 'GOAL_WORKFLOW_CANCELLED', 'GOAL_ADMISSION_RECONCILIATION_REQUIRED',
    'GOAL_AUTHORIZATION_EXPIRED', 'GOAL_RESTORE_DIVERGENCE', 'GOAL_REASONING_RECONCILIATION_REQUIRED'])
    THEN reference ELSE 'GOAL_REASONING_RECONCILIATION_REQUIRED' END
$$;

-- Enqueue one notice. NULL: the Goal has no active intake binding to its route Owner (nothing is written; the relay
-- keeps the event unacknowledged). Any mismatch with the committed source event raises.
CREATE FUNCTION v2.enqueue_telegram_workflow_notice(p_scope text, p_goal text, p_event text, p_code text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  source_code text;
  bound record;
  queued bigint;
BEGIN
  IF NOT v2.telegram_notice_producer(p_scope) OR NOT EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton
      AND (d.environment_id, d.policy_digest) = (v2.setting('environment'), v2.setting('policy'))) THEN
    RAISE EXCEPTION 'telegram_notice_producer' USING ERRCODE = '42501';
  END IF;
  SELECT v2.telegram_notice_code(o.body->'reference'->>'evidenceId') INTO source_code
  FROM v2.outbox o JOIN v2.goals g ON (g.scope_id, g.goal_id) = (o.scope_id, o.goal_id)
  WHERE (o.scope_id, o.goal_id, o.event_id) = (p_scope, p_goal, p_event) AND g.body->>'environmentId' = v2.setting('environment')
    AND (o.delivery_channel = 'workflow-notice' OR (o.delivery_channel = 'reasoning-notice' AND EXISTS (
      SELECT 1 FROM v2.reasoning_notices n WHERE (n.scope_id, n.goal_id, n.event_id) = (o.scope_id, o.goal_id, o.event_id)
        AND n.code = 'reconciliation_required')));
  IF NOT FOUND OR source_code IS DISTINCT FROM p_code THEN
    RAISE EXCEPTION 'telegram_notice_source' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO bound FROM v2.telegram_intake_notice_binding(p_scope, p_goal);
  IF NOT FOUND THEN RETURN NULL; END IF;
  -- One sender sequence per Goal (0098's lock).
  PERFORM pg_advisory_xact_lock(hashtextextended('telegram-outbox:' || p_scope || '/' || p_goal, 0));
  SELECT o.sequence INTO queued FROM v2.telegram_outbox o
  WHERE (o.scope_id, o.goal_id, o.binding_id, o.event_id, o.kind) = (p_scope, p_goal, bound.binding_id, p_event, 'status');
  IF FOUND THEN RETURN queued; END IF;
  INSERT INTO v2.telegram_outbox (scope_id,goal_id,sequence,binding_id,environment_id,bot_id,chat_id,topic_id,event_id,kind,payload)
  SELECT p_scope, p_goal, COALESCE(max(o.sequence), 0) + 1, bound.binding_id, v2.setting('environment'), bound.bot_id,
    bound.chat_id, bound.topic_id, p_event, 'status', jsonb_build_object('text', 'Goal đang bị chặn: ' || source_code)
  FROM v2.telegram_outbox o WHERE (o.scope_id, o.goal_id) = (p_scope, p_goal)
  RETURNING sequence INTO queued;
  RETURN queued;
END $$;

-- The sender's fence: the commissioned poll operator of the binding's bot, the Goal's binding still the one the row was
-- pinned to.
CREATE FUNCTION v2.telegram_intake_notice_route(p_scope text, p_goal text, p_binding text, p_chat text, p_topic text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  bound record;
BEGIN
  IF NOT v2.telegram_notice_sender(p_scope, v2.setting('telegram_bot')) THEN
    RAISE EXCEPTION 'telegram_notice_sender' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO bound FROM v2.telegram_intake_notice_binding(p_scope, p_goal);
  IF NOT FOUND OR (bound.binding_id, bound.bot_id, bound.chat_id, bound.topic_id)
      IS DISTINCT FROM (p_binding, v2.setting('telegram_bot'), p_chat, p_topic) THEN
    RETURN false;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('telegram-outbox:' || p_scope || '/' || p_goal, 0));
  RETURN true;
END $$;

-- The Goals of this bot with a `status` row to send or to account for, and each Goal's active intake binding.
CREATE FUNCTION v2.telegram_intake_notice_goals(p_after text)
RETURNS TABLE (goal_id text, binding_id text, chat_id text, topic_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF NOT v2.telegram_notice_sender(v2.selected_scope(), v2.setting('telegram_bot')) THEN
    RAISE EXCEPTION 'telegram_notice_sender' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY SELECT DISTINCT ON (o.goal_id) o.goal_id::text, b.binding_id::text, b.chat_id, b.topic_id
    FROM v2.telegram_outbox o JOIN v2.telegram_bindings b ON b.binding_id = o.binding_id
    WHERE o.scope_id = v2.selected_scope() AND o.environment_id = v2.setting('environment') AND o.bot_id = v2.setting('telegram_bot')
      AND o.kind = 'status' AND o.state IN ('pending', 'sending') AND o.goal_id > p_after
      AND b.active AND b.binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$'
    ORDER BY o.goal_id LIMIT 32;
END $$;

-- 0098's head, on the intake fence. A row still 'sending' was left by a sender that died or lost the reply after
-- dispatch (the caller holds the bot's poll lease): it becomes delivery_unknown and blocks every later row.
CREATE FUNCTION v2.telegram_intake_notice_head(p_scope text, p_goal text, p_binding text, p_chat text, p_topic text)
RETURNS TABLE (sequence bigint, state text, event_id text, payload jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  head v2.telegram_outbox%ROWTYPE;
BEGIN
  IF NOT v2.telegram_intake_notice_route(p_scope, p_goal, p_binding, p_chat, p_topic) THEN RETURN; END IF;
  -- No row lock: FOR UPDATE would apply the sender's UPDATE policy and hide a head of another kind. The route's
  -- per-Goal advisory lock (held to commit) already serializes this with the producer and with start.
  SELECT * INTO head FROM v2.telegram_outbox o WHERE (o.scope_id, o.goal_id) = (p_scope, p_goal) AND o.state NOT IN ('sent','obsolete','delivery_unknown')
    ORDER BY o.sequence LIMIT 1;
  IF NOT FOUND THEN RETURN; END IF;
  IF head.state = 'sending' AND head.kind = 'status' THEN
    UPDATE v2.telegram_outbox o SET state = 'delivery_unknown', finished_at = clock_timestamp()
      WHERE (o.scope_id, o.goal_id, o.sequence) = (p_scope, p_goal, head.sequence);
    head.state := 'delivery_unknown';
  END IF;
  -- Another kind or another pin at the head is not this sender's to send.
  IF head.state IN ('pending', 'sending') AND (head.kind, head.binding_id, head.chat_id, head.topic_id)
      IS DISTINCT FROM ('status', p_binding, p_chat, p_topic) THEN
    head.state := 'stale';
  END IF;
  RETURN QUERY SELECT head.sequence::bigint, head.state, CASE WHEN head.state = 'pending' THEN head.event_id::text END,
    CASE WHEN head.state = 'pending' THEN head.payload END;
END $$;

-- pending -> sending, committed before the request leaves the process. The returned attempt alone finishes the claim.
CREATE FUNCTION v2.start_telegram_intake_notice(p_scope text, p_goal text, p_binding text, p_chat text, p_topic text,
  p_sequence bigint) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  claimed uuid;
BEGIN
  IF NOT v2.telegram_intake_notice_route(p_scope, p_goal, p_binding, p_chat, p_topic) THEN RETURN NULL; END IF;
  UPDATE v2.telegram_outbox o SET state = 'sending', send_started_at = clock_timestamp(), attempt = gen_random_uuid()
  WHERE (o.scope_id, o.goal_id, o.sequence, o.binding_id, o.chat_id, o.topic_id, o.kind)
      = (p_scope, p_goal, p_sequence, p_binding, p_chat, p_topic, 'status')
    AND o.state = 'pending'
    AND NOT EXISTS (SELECT 1 FROM v2.telegram_outbox e WHERE (e.scope_id, e.goal_id) = (p_scope, p_goal)
      AND e.sequence < p_sequence AND e.state NOT IN ('sent','obsolete'))
  RETURNING o.attempt INTO claimed;
  RETURN claimed;
END $$;

-- The dispatch check: the claimed row is still this sender's and the binding still current, locked until commit. NULL:
-- the binding, its route or its Owner is no longer the pinned one; nothing was sent, so the caller releases its claim
-- (the row stays pending for the pin, sent once if the same pin is restored) and stops that Goal. false: the claim is
-- not this attempt's.
CREATE FUNCTION v2.telegram_intake_notice_dispatch(p_scope text, p_goal text, p_binding text, p_chat text, p_topic text,
  p_sequence bigint, p_event text, p_attempt uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF NOT v2.telegram_intake_notice_route(p_scope, p_goal, p_binding, p_chat, p_topic) THEN RETURN NULL; END IF;
  RETURN EXISTS (SELECT 1 FROM v2.telegram_outbox o
    WHERE (o.scope_id, o.goal_id, o.sequence, o.binding_id, o.event_id, o.kind, o.attempt)
      = (p_scope, p_goal, p_sequence, p_binding, p_event, 'status', p_attempt) AND o.state = 'sending');
END $$;

-- 0098's finish for a `status` row: only the sender holding the attempt ID may finish it, even after the binding moved.
CREATE FUNCTION v2.finish_telegram_intake_notice(p_scope text, p_goal text, p_binding text, p_sequence bigint,
  p_result text, p_message bigint, p_attempt uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF NOT v2.telegram_notice_sender(p_scope, v2.setting('telegram_bot')) THEN
    RAISE EXCEPTION 'telegram_notice_sender' USING ERRCODE = '42501';
  END IF;
  IF p_result NOT IN ('sent','released','unknown','obsolete') OR (p_result = 'sent') <> (p_message IS NOT NULL) THEN
    RAISE EXCEPTION 'telegram_outbox_result' USING ERRCODE = '22023';
  END IF;
  UPDATE v2.telegram_outbox o SET
    state = CASE p_result WHEN 'sent' THEN 'sent' WHEN 'unknown' THEN 'delivery_unknown' WHEN 'obsolete' THEN 'obsolete' ELSE 'pending' END,
    message_id = p_message,
    send_started_at = CASE WHEN p_result = 'released' THEN NULL ELSE o.send_started_at END,
    finished_at = CASE WHEN p_result = 'released' THEN NULL ELSE clock_timestamp() END,
    attempt = CASE WHEN p_result = 'released' THEN NULL ELSE o.attempt END
  WHERE (o.scope_id, o.goal_id, o.sequence, o.binding_id, o.kind) = (p_scope, p_goal, p_sequence, p_binding, 'status')
    AND o.bot_id = v2.setting('telegram_bot') AND o.state = 'sending' AND o.attempt = p_attempt;
  RETURN FOUND;
END $$;

GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.telegram_notice_producer(text) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_notice_sender(text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_intake_notice_binding(text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_notice_code(text) OWNER TO v2_policy;
ALTER FUNCTION v2.enqueue_telegram_workflow_notice(text,text,text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_intake_notice_route(text,text,text,text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_intake_notice_goals(text) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_intake_notice_head(text,text,text,text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.start_telegram_intake_notice(text,text,text,text,text,bigint) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_intake_notice_dispatch(text,text,text,text,text,bigint,text,uuid) OWNER TO v2_policy;
ALTER FUNCTION v2.finish_telegram_intake_notice(text,text,text,bigint,text,bigint,uuid) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_notice_producer(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_notice_sender(text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_intake_notice_binding(text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_notice_code(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.enqueue_telegram_workflow_notice(text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_intake_notice_route(text,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_intake_notice_goals(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_intake_notice_head(text,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.start_telegram_intake_notice(text,text,text,text,text,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_intake_notice_dispatch(text,text,text,text,text,bigint,text,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.finish_telegram_intake_notice(text,text,text,bigint,text,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.enqueue_telegram_workflow_notice(text,text,text,text) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.telegram_intake_notice_goals(text) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.telegram_intake_notice_head(text,text,text,text,text) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.start_telegram_intake_notice(text,text,text,text,text,bigint) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.telegram_intake_notice_dispatch(text,text,text,text,text,bigint,text,uuid) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.finish_telegram_intake_notice(text,text,text,bigint,text,bigint,uuid) TO v2_app;
