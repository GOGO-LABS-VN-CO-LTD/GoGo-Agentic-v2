-- Issue #355: durable Telegram notifications. One row per (run, binding, committed event, kind),
-- sent strictly in run sequence to the Topic pinned at enqueue. v2_app reaches the table only
-- through the definer functions below, each fenced by the active binding and the Owner session.
-- (scope_id,event_id) is already unique, so this index only lets a row prove its event is this Goal's.
CREATE UNIQUE INDEX inbox_goal_event ON v2.inbox (scope_id, goal_id, event_id);
CREATE TABLE v2.telegram_outbox (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL CHECK (sequence > 0),
  binding_id v2.id NOT NULL REFERENCES v2.telegram_bindings (binding_id),
  environment_id v2.id NOT NULL,
  bot_id text NOT NULL CHECK (bot_id ~ '^[1-9][0-9]{0,19}$'),
  chat_id text NOT NULL CHECK (chat_id ~ '^-?[1-9][0-9]{0,19}$'),
  topic_id text NOT NULL CHECK (topic_id ~ '^[1-9][0-9]{0,19}$'),
  event_id v2.id NOT NULL,
  kind text NOT NULL CHECK (kind IN ('plan_ready','status','pr_verified','completion')),
  payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object' AND (payload - 'text' - 'reply_markup') = '{}'::jsonb
    AND jsonb_typeof(payload->'text') = 'string' AND char_length(payload->>'text') BETWEEN 1 AND 4096
    AND (NOT payload ? 'reply_markup' OR jsonb_typeof(payload->'reply_markup'->'inline_keyboard') = 'array')),
  state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','sending','sent','delivery_unknown','obsolete')),
  message_id bigint CHECK (message_id > 0),
  enqueued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  send_started_at timestamptz,
  finished_at timestamptz,
  attempt uuid,
  PRIMARY KEY (scope_id, goal_id, sequence),
  UNIQUE (scope_id, goal_id, binding_id, event_id, kind),
  FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals,
  FOREIGN KEY (scope_id, goal_id, event_id) REFERENCES v2.inbox (scope_id, goal_id, event_id),
  CHECK ((state = 'sent') = (message_id IS NOT NULL)),
  CHECK ((state = 'pending') = (send_started_at IS NULL)),
  CHECK ((state = 'pending') = (attempt IS NULL)),
  CHECK ((state IN ('sent','delivery_unknown','obsolete')) = (finished_at IS NOT NULL))
);

ALTER TABLE v2.telegram_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_outbox_owner ON v2.telegram_outbox TO v2_policy USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'gogo_telegram'
    AND v2.setting('purpose') = 'owner-review' AND bot_id = v2.setting('telegram_bot')
    AND environment_id = v2.setting('environment')
);
GRANT SELECT, INSERT, UPDATE (state, message_id, send_started_at, finished_at, attempt) ON v2.telegram_outbox TO v2_policy;

-- The caller proves the exact active route and that the sender is the authenticated Telegram user.
CREATE FUNCTION v2.telegram_outbox_route(p_binding text, p_scope text, p_goal text, p_chat text, p_topic text,
  p_sender text, p_ref text) RETURNS boolean
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF encode(sha256(convert_to(p_sender, 'UTF8')), 'hex') IS DISTINCT FROM v2.setting('external_digest') THEN
    RETURN false;
  END IF;
  IF NOT v2.lock_telegram_binding(p_binding, p_scope, p_goal, v2.setting('telegram_bot'), p_chat, p_topic, p_sender, p_ref) THEN
    RETURN false;
  END IF;
  -- One sender sequence per run.
  PERFORM pg_advisory_xact_lock(hashtextextended('telegram-outbox:' || p_scope || '/' || p_goal, 0));
  RETURN true;
END $$;

CREATE FUNCTION v2.enqueue_telegram_outbox(p_binding text, p_scope text, p_goal text, p_chat text, p_topic text,
  p_sender text, p_ref text, p_event text, p_kind text, p_payload jsonb) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  queued bigint;
BEGIN
  -- Only plan_ready has a producer. A later kind lands with its own receipt check in the migration
  -- that adds its producer, so no caller can enqueue status/pr_verified/completion without that proof.
  IF p_kind IS DISTINCT FROM 'plan_ready' THEN
    RAISE EXCEPTION 'telegram_outbox_kind' USING ERRCODE = '22023';
  END IF;
  IF NOT v2.telegram_outbox_route(p_binding, p_scope, p_goal, p_chat, p_topic, p_sender, p_ref) THEN RETURN NULL; END IF;
  SELECT o.sequence INTO queued FROM v2.telegram_outbox o
  WHERE (o.scope_id,o.goal_id,o.binding_id,o.event_id,o.kind) = (p_scope,p_goal,p_binding,p_event,p_kind);
  IF FOUND THEN RETURN queued; END IF;
  INSERT INTO v2.telegram_outbox (scope_id,goal_id,sequence,binding_id,environment_id,bot_id,chat_id,topic_id,event_id,kind,payload)
  SELECT p_scope, p_goal, COALESCE(max(o.sequence), 0) + 1, p_binding, v2.setting('environment'), v2.setting('telegram_bot'),
    p_chat, p_topic, p_event, p_kind, p_payload
  FROM v2.telegram_outbox o WHERE (o.scope_id,o.goal_id) = (p_scope,p_goal)
  RETURNING sequence INTO queued;
  RETURN queued;
END $$;

CREATE FUNCTION v2.telegram_outbox_events(p_binding text, p_scope text, p_goal text, p_chat text, p_topic text,
  p_sender text, p_ref text) RETURNS TABLE (event_id text, kind text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF NOT v2.telegram_outbox_route(p_binding, p_scope, p_goal, p_chat, p_topic, p_sender, p_ref) THEN RETURN; END IF;
  RETURN QUERY SELECT o.event_id::text, o.kind FROM v2.telegram_outbox o
    WHERE (o.scope_id,o.goal_id,o.binding_id) = (p_scope,p_goal,p_binding);
END $$;

-- The caller holds the per-bot poll lease, so a row still 'sending' here was left by a sender that
-- died or lost the reply after dispatch. It becomes delivery_unknown and blocks every later row.
CREATE FUNCTION v2.telegram_outbox_head(p_binding text, p_scope text, p_goal text, p_chat text, p_topic text,
  p_sender text, p_ref text) RETURNS TABLE (sequence bigint, state text, event_id text, payload jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  head v2.telegram_outbox%ROWTYPE;
BEGIN
  IF NOT v2.telegram_outbox_route(p_binding, p_scope, p_goal, p_chat, p_topic, p_sender, p_ref) THEN RETURN; END IF;
  SELECT * INTO head FROM v2.telegram_outbox o WHERE (o.scope_id,o.goal_id) = (p_scope,p_goal) AND o.state NOT IN ('sent','obsolete')
    ORDER BY o.sequence LIMIT 1 FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  IF head.state = 'sending' THEN
    UPDATE v2.telegram_outbox o SET state = 'delivery_unknown', finished_at = clock_timestamp()
      WHERE (o.scope_id,o.goal_id,o.sequence) = (p_scope,p_goal,head.sequence);
    head.state := 'delivery_unknown';
  END IF;
  IF head.state = 'pending' AND (head.binding_id,head.chat_id,head.topic_id) IS DISTINCT FROM (p_binding,p_chat,p_topic) THEN
    head.state := 'stale';
  END IF;
  RETURN QUERY SELECT head.sequence::bigint, head.state, CASE WHEN head.state = 'pending' THEN head.event_id::text END,
    CASE WHEN head.state = 'pending' THEN head.payload END;
END $$;

-- The returned attempt id is the only key that can finish this claim.
CREATE FUNCTION v2.start_telegram_outbox_send(p_binding text, p_scope text, p_goal text, p_chat text, p_topic text,
  p_sender text, p_ref text, p_sequence bigint) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  claimed uuid;
BEGIN
  IF NOT v2.telegram_outbox_route(p_binding, p_scope, p_goal, p_chat, p_topic, p_sender, p_ref) THEN RETURN NULL; END IF;
  UPDATE v2.telegram_outbox o SET state = 'sending', send_started_at = clock_timestamp(), attempt = gen_random_uuid()
  WHERE (o.scope_id,o.goal_id,o.sequence,o.binding_id,o.chat_id,o.topic_id) = (p_scope,p_goal,p_sequence,p_binding,p_chat,p_topic)
    AND o.state = 'pending'
    AND NOT EXISTS (SELECT 1 FROM v2.telegram_outbox e WHERE (e.scope_id,e.goal_id) = (p_scope,p_goal)
      AND e.sequence < p_sequence AND e.state NOT IN ('sent','obsolete'))
  RETURNING o.attempt INTO claimed;
  RETURN claimed;
END $$;

-- A receipt is recorded even when the binding rotated after the dispatch check committed, but
-- only by the sender holding the attempt id start returned: another session cannot release a send.
CREATE FUNCTION v2.finish_telegram_outbox_send(p_binding text, p_scope text, p_goal text, p_sequence bigint,
  p_result text, p_message bigint, p_attempt uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF p_result NOT IN ('sent','released','unknown','obsolete') OR (p_result = 'sent') <> (p_message IS NOT NULL) THEN
    RAISE EXCEPTION 'telegram_outbox_result' USING ERRCODE = '22023';
  END IF;
  UPDATE v2.telegram_outbox o SET
    state = CASE p_result WHEN 'sent' THEN 'sent' WHEN 'unknown' THEN 'delivery_unknown' WHEN 'obsolete' THEN 'obsolete' ELSE 'pending' END,
    message_id = p_message,
    send_started_at = CASE WHEN p_result = 'released' THEN NULL ELSE o.send_started_at END,
    finished_at = CASE WHEN p_result = 'released' THEN NULL ELSE clock_timestamp() END,
    attempt = CASE WHEN p_result = 'released' THEN NULL ELSE o.attempt END
  WHERE (o.scope_id,o.goal_id,o.sequence,o.binding_id) = (p_scope,p_goal,p_sequence,p_binding) AND o.state = 'sending'
    AND o.attempt = p_attempt;
  RETURN FOUND;
END $$;

GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.telegram_outbox_route(text,text,text,text,text,text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.enqueue_telegram_outbox(text,text,text,text,text,text,text,text,text,jsonb) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_outbox_events(text,text,text,text,text,text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.telegram_outbox_head(text,text,text,text,text,text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.start_telegram_outbox_send(text,text,text,text,text,text,text,bigint) OWNER TO v2_policy;
ALTER FUNCTION v2.finish_telegram_outbox_send(text,text,text,bigint,text,bigint,uuid) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_outbox_route(text,text,text,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.enqueue_telegram_outbox(text,text,text,text,text,text,text,text,text,jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_outbox_events(text,text,text,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.telegram_outbox_head(text,text,text,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.start_telegram_outbox_send(text,text,text,text,text,text,text,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION v2.finish_telegram_outbox_send(text,text,text,bigint,text,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.enqueue_telegram_outbox(text,text,text,text,text,text,text,text,text,jsonb) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.telegram_outbox_events(text,text,text,text,text,text,text) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.telegram_outbox_head(text,text,text,text,text,text,text) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.start_telegram_outbox_send(text,text,text,text,text,text,text,bigint) TO v2_app;
GRANT EXECUTE ON FUNCTION v2.finish_telegram_outbox_send(text,text,text,bigint,text,bigint,uuid) TO v2_app;
