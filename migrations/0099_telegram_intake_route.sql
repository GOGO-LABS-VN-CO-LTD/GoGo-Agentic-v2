-- #269: a commissioned intake route lets the host poll accept a request before any Goal binding exists.
CREATE TABLE v2.telegram_intake_routes (
  route_id v2.id PRIMARY KEY,
  environment_id v2.id NOT NULL,
  bot_id text NOT NULL CHECK (bot_id ~ '^[1-9][0-9]{0,19}$'),
  chat_id text NOT NULL CHECK (chat_id ~ '^-?[1-9][0-9]{0,19}$'),
  scope_id text NOT NULL REFERENCES v2.scopes,
  owner_user_id text NOT NULL CHECK (owner_user_id ~ '^[1-9][0-9]{0,19}$'),
  repository text NOT NULL CHECK (repository ~ '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$'),
  base_ref text NOT NULL CHECK (base_ref ~ '^[A-Za-z0-9][A-Za-z0-9_./-]{0,254}$'),
  allowed_paths text[] NOT NULL CHECK (array_ndims(allowed_paths) = 1 AND cardinality(allowed_paths) BETWEEN 1 AND 32
    AND array_position(allowed_paths, NULL) IS NULL),
  active boolean NOT NULL DEFAULT true
);
CREATE UNIQUE INDEX telegram_intake_active_chat ON v2.telegram_intake_routes (environment_id,bot_id,chat_id) WHERE active;

ALTER TABLE v2.telegram_intake_routes ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_intake_routes FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_intake_provision ON v2.telegram_intake_routes TO v2_provision USING (true);
GRANT SELECT, INSERT, UPDATE ON v2.telegram_intake_routes TO v2_provision;

-- The poll operator reads only the active route of its own environment, bot and scope.
CREATE POLICY telegram_intake_read ON v2.telegram_intake_routes FOR SELECT TO v2_app USING (
  active AND environment_id = v2.setting('environment') AND v2.telegram_poll_operator(scope_id, bot_id)
);
GRANT SELECT (route_id,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths,active)
  ON v2.telegram_intake_routes TO v2_app;

-- One request per Topic, across every Product on the bot. The first accepted message claims its Topic;
-- later text there belongs to that request, and a retry of the same update never sends a second reply.
CREATE TABLE v2.telegram_intake_topics (
  environment_id v2.id NOT NULL,
  bot_id text NOT NULL CHECK (bot_id ~ '^[1-9][0-9]{0,19}$'),
  chat_id text NOT NULL CHECK (chat_id ~ '^-?[1-9][0-9]{0,19}$'),
  topic_id text NOT NULL CHECK (topic_id ~ '^[1-9][0-9]{0,19}$'),
  scope_id text NOT NULL REFERENCES v2.scopes,
  route_id v2.id NOT NULL REFERENCES v2.telegram_intake_routes,
  generation bigint NOT NULL CHECK (generation >= 0),
  update_id bigint NOT NULL CHECK (update_id >= 0),
  message_digest v2.digest NOT NULL,
  reply_state text NOT NULL DEFAULT 'pending' CHECK (reply_state IN ('pending','sending','sent')),
  accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (environment_id, bot_id, chat_id, topic_id)
);
ALTER TABLE v2.telegram_intake_topics ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_intake_topics FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_intake_topic_read ON v2.telegram_intake_topics FOR SELECT TO v2_app USING (
  environment_id = v2.setting('environment') AND v2.telegram_poll_operator(scope_id, bot_id)
);
CREATE POLICY telegram_intake_topic_claim ON v2.telegram_intake_topics FOR INSERT TO v2_app WITH CHECK (
  environment_id = v2.setting('environment') AND v2.telegram_poll_operator(scope_id, bot_id)
  AND EXISTS (SELECT 1 FROM v2.telegram_intake_routes r WHERE r.route_id = telegram_intake_topics.route_id AND r.active
    AND (r.environment_id,r.bot_id,r.chat_id,r.scope_id)
      = (telegram_intake_topics.environment_id,telegram_intake_topics.bot_id,telegram_intake_topics.chat_id,telegram_intake_topics.scope_id))
);
GRANT SELECT (environment_id,bot_id,chat_id,topic_id,scope_id,route_id,generation,update_id,message_digest,accepted_at),
  INSERT (environment_id,bot_id,chat_id,topic_id,scope_id,route_id,generation,update_id,message_digest)
  ON v2.telegram_intake_topics TO v2_app;

-- Delivery is monotone: pending -> sending before the wire, sending -> sent only after ACK.
CREATE POLICY telegram_intake_topic_delivery ON v2.telegram_intake_topics FOR UPDATE TO v2_app
  USING (environment_id = v2.setting('environment') AND v2.telegram_poll_operator(scope_id, bot_id)
    AND reply_state IN ('pending','sending'))
  WITH CHECK (environment_id = v2.setting('environment') AND v2.telegram_poll_operator(scope_id, bot_id)
    AND reply_state IN ('sending','sent'));
GRANT SELECT (reply_state), UPDATE (reply_state) ON v2.telegram_intake_topics TO v2_app;

-- Serialize all activations (including inserts into an empty bot) with the intake cursor transaction.
CREATE FUNCTION v2.telegram_intake_binding_fence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('telegram-intake-binding:' || NEW.bot_id, 0));
  RETURN NEW;
END
$$;
CREATE TRIGGER telegram_intake_binding_fence BEFORE INSERT OR UPDATE ON v2.telegram_bindings
  FOR EACH ROW WHEN (NEW.active) EXECUTE FUNCTION v2.telegram_intake_binding_fence();
REVOKE ALL ON FUNCTION v2.telegram_intake_binding_fence() FROM PUBLIC;

CREATE POLICY telegram_intake_route_fence_read ON v2.telegram_intake_routes FOR SELECT TO v2_policy USING (true);
GRANT SELECT (environment_id,bot_id,scope_id,chat_id,active) ON v2.telegram_intake_routes TO v2_policy;
CREATE POLICY telegram_intake_topic_fence_read ON v2.telegram_intake_topics FOR SELECT TO v2_policy USING (true);
GRANT SELECT (environment_id,bot_id,chat_id,topic_id) ON v2.telegram_intake_topics TO v2_policy;

-- The intake lane must not consume updates that belong to a Goal-bound lane of the same bot, in any Product.
-- Only a boolean leaves the definer, and only for the poll operator of that environment and bot.
-- v2_policy already reads every binding through telegram_binding_fence_read (0053).
GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.telegram_intake_bot_bound(target_environment text, target_bot text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.telegram_bindings b
    WHERE b.environment_id = target_environment AND b.bot_id = target_bot AND b.active)
  WHERE target_environment = v2.setting('environment') AND target_bot = v2.setting('telegram_bot')
    AND EXISTS (SELECT 1 FROM v2.telegram_intake_routes r
      WHERE r.active AND r.scope_id = v2.selected_scope()
        AND r.environment_id = target_environment AND r.bot_id = target_bot)
    AND v2.owned(v2.selected_scope(), 'telegram_poll') AND v2.setting('role') = 'service'
    AND v2.setting('channel') = 'worker' AND v2.setting('purpose') = 'telegram-poll'
$$;
ALTER FUNCTION v2.telegram_intake_bot_bound(text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_intake_bot_bound(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_intake_bot_bound(text,text) TO v2_app;
-- A commissioned chat can change Product. Its previous claims still occupy their Topics.
CREATE FUNCTION v2.telegram_intake_topic_taken(target_environment text, target_bot text, target_chat text, target_topic text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.telegram_intake_topics t
    WHERE (t.environment_id,t.bot_id,t.chat_id,t.topic_id) = (target_environment,target_bot,target_chat,target_topic))
  WHERE target_environment = v2.setting('environment') AND target_bot = v2.setting('telegram_bot')
    AND v2.owned(v2.selected_scope(), 'telegram_poll') AND v2.setting('role') = 'service'
    AND v2.setting('channel') = 'worker' AND v2.setting('purpose') = 'telegram-poll'
    AND EXISTS (SELECT 1 FROM v2.telegram_intake_routes r WHERE r.active AND r.scope_id = v2.selected_scope()
      AND (r.environment_id,r.bot_id,r.chat_id) = (target_environment,target_bot,target_chat))
$$;
ALTER FUNCTION v2.telegram_intake_topic_taken(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_intake_topic_taken(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_intake_topic_taken(text,text,text,text) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
