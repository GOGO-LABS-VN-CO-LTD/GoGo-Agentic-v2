CREATE TABLE v2.telegram_polls (
  bot_id v2.id PRIMARY KEY,
  scope_id text NOT NULL REFERENCES v2.scopes CHECK (v2.product_scope(scope_id)),
  epoch v2.counter NOT NULL DEFAULT 0,
  state text NOT NULL DEFAULT 'ready' CHECK (state IN ('ready','open','conflict')),
  next_offset v2.counter NOT NULL DEFAULT 0,
  confirmed_offset v2.counter NOT NULL DEFAULT 0 CHECK (confirmed_offset <= next_offset),
  UNIQUE (bot_id, scope_id)
);

CREATE TABLE v2.telegram_updates (
  bot_id v2.id NOT NULL,
  update_id v2.counter NOT NULL,
  scope_id text NOT NULL,
  disposition text NOT NULL CHECK (disposition IN ('bot_origin','command')),
  goal_id v2.id,
  command_id v2.id,
  event_id v2.id,
  PRIMARY KEY (bot_id, update_id),
  FOREIGN KEY (bot_id, scope_id) REFERENCES v2.telegram_polls (bot_id, scope_id),
  FOREIGN KEY (scope_id, goal_id, command_id) REFERENCES v2.inbox (scope_id, goal_id, command_id),
  FOREIGN KEY (scope_id, event_id) REFERENCES v2.inbox (scope_id, event_id),
  CHECK ((disposition = 'command' AND goal_id IS NOT NULL AND command_id IS NOT NULL AND event_id IS NOT NULL)
    OR (disposition = 'bot_origin' AND goal_id IS NULL AND command_id IS NULL AND event_id IS NULL))
);

ALTER TABLE v2.telegram_polls ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_polls FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_updates ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_updates FORCE ROW LEVEL SECURITY;

CREATE POLICY telegram_poll_owner ON v2.telegram_polls TO v2_app USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
    AND v2.setting('channel') = 'gogo_telegram' AND bot_id = v2.setting('telegram_bot')
);
CREATE POLICY telegram_update_owner ON v2.telegram_updates TO v2_app USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
    AND v2.setting('channel') = 'gogo_telegram' AND bot_id = v2.setting('telegram_bot')
);
GRANT SELECT, INSERT, UPDATE (epoch, state, next_offset, confirmed_offset) ON v2.telegram_polls TO v2_app;
GRANT SELECT, INSERT ON v2.telegram_updates TO v2_app;

ALTER TABLE v2.telegram_polls ADD COLUMN generation v2.counter NOT NULL DEFAULT 0;
ALTER TABLE v2.telegram_updates
  ADD COLUMN generation v2.counter NOT NULL DEFAULT 0,
  DROP CONSTRAINT telegram_updates_pkey,
  DROP CONSTRAINT telegram_updates_disposition_check,
  DROP CONSTRAINT telegram_updates_check,
  ADD PRIMARY KEY (bot_id, generation, update_id),
  ADD CHECK ((disposition = 'command' AND goal_id IS NOT NULL AND command_id IS NOT NULL AND event_id IS NOT NULL)
    OR (disposition IN ('bot_origin','rejected','reply') AND goal_id IS NULL AND command_id IS NULL AND event_id IS NULL));

CREATE TABLE v2.telegram_poll_resets (
  bot_id v2.id NOT NULL,
  scope_id text NOT NULL,
  epoch v2.counter NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  reset_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  from_offset v2.counter NOT NULL,
  to_offset v2.counter NOT NULL,
  reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 512),
  PRIMARY KEY (bot_id, epoch),
  FOREIGN KEY (bot_id, scope_id) REFERENCES v2.telegram_polls (bot_id, scope_id)
);

ALTER TABLE v2.telegram_poll_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_poll_resets FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_poll_reset_audit_owner ON v2.telegram_poll_resets TO v2_owner USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
    AND v2.setting('purpose') = 'owner-review' AND v2.setting('channel') = 'gogo_telegram'
    AND bot_id = v2.setting('telegram_bot')
);

-- The migration owner is the definer of the reset function and remains subject to RLS.
CREATE POLICY telegram_poll_reset_owner ON v2.telegram_polls TO v2_owner USING (
  v2.owned(scope_id, 'command') AND v2.setting('role') = 'owner'
    AND v2.setting('purpose') = 'owner-review' AND v2.setting('channel') = 'gogo_telegram'
    AND bot_id = v2.setting('telegram_bot')
);

CREATE FUNCTION v2.guard_telegram_poll_cursor() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF current_user = 'v2_owner' AND OLD.state = 'conflict' AND NEW.state = 'ready'
      AND NEW.epoch = OLD.epoch + 1 THEN
    IF EXISTS (
      SELECT 1 FROM v2.telegram_poll_resets r
      WHERE (r.bot_id,r.epoch,r.from_offset,r.to_offset) = (OLD.bot_id,NEW.epoch,OLD.next_offset,NEW.next_offset)
    ) THEN
      RETURN NEW;
    END IF;
  END IF;
  IF NEW.next_offset < OLD.next_offset OR NEW.generation <> OLD.generation
      OR (OLD.state = 'conflict' AND NEW IS DISTINCT FROM OLD) THEN
    RAISE EXCEPTION 'telegram_poll_cursor_guard' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER telegram_poll_cursor_guard BEFORE UPDATE ON v2.telegram_polls
  FOR EACH ROW EXECUTE FUNCTION v2.guard_telegram_poll_cursor();

CREATE FUNCTION v2.reset_telegram_poll(p_bot_id v2.id, p_expected v2.counter, p_target v2.counter, p_reason text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  lane v2.telegram_polls%ROWTYPE;
BEGIN
  SELECT * INTO lane FROM v2.telegram_polls p
  WHERE p.bot_id = p_bot_id AND p.state = 'conflict' AND p.next_offset = p_expected FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;

  INSERT INTO v2.telegram_poll_resets (bot_id,scope_id,epoch,actor_id,principal_id,from_offset,to_offset,reason)
  VALUES (lane.bot_id,lane.scope_id,lane.epoch+1,v2.setting('actor'),v2.setting('principal'),lane.next_offset,p_target,p_reason);
  UPDATE v2.telegram_polls SET state='ready', epoch=lane.epoch+1, next_offset=p_target,
    confirmed_offset=CASE WHEN p_target < lane.next_offset THEN 0 ELSE lane.confirmed_offset END,
    generation=CASE WHEN p_target < lane.next_offset THEN lane.epoch+1 ELSE lane.generation END
  WHERE bot_id=lane.bot_id;
  RETURN lane.epoch+1;
END
$$;

REVOKE ALL ON FUNCTION v2.reset_telegram_poll(v2.id,v2.counter,v2.counter,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.reset_telegram_poll(v2.id,v2.counter,v2.counter,text) TO v2_app;

-- A live request keeps the random preimage in memory. Legacy open rows can only be reset.
ALTER TABLE v2.telegram_polls ADD COLUMN request_digest bytea;
GRANT UPDATE (request_digest) ON v2.telegram_polls TO v2_app;

CREATE OR REPLACE FUNCTION v2.guard_telegram_poll_cursor() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF current_user = 'v2_owner' AND OLD.state IN ('conflict','open') AND NEW.state = 'ready'
      AND NEW.epoch = OLD.epoch + 1 THEN
    IF EXISTS (
        SELECT 1 FROM v2.telegram_poll_resets r
        WHERE (r.bot_id,r.epoch,r.from_offset,r.to_offset) = (OLD.bot_id,NEW.epoch,OLD.next_offset,NEW.next_offset)
    ) THEN RETURN NEW; END IF;
  END IF;
  IF NEW.next_offset < OLD.next_offset OR NEW.generation <> OLD.generation
      OR (OLD.state = 'conflict' AND NEW IS DISTINCT FROM OLD)
      OR (OLD.state = 'open' AND current_user <> 'v2_owner') THEN
    RAISE EXCEPTION 'telegram_poll_cursor_guard' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION v2.finish_telegram_poll(p_bot v2.id, p_epoch v2.counter, p_offset v2.counter, p_nonce text, p_result text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  UPDATE v2.telegram_polls SET state=CASE WHEN p_result='conflict' THEN 'conflict' ELSE 'ready' END,
    confirmed_offset=CASE WHEN p_result='success' THEN p_offset ELSE confirmed_offset END, request_digest=NULL
    WHERE bot_id=p_bot AND epoch=p_epoch AND next_offset=p_offset AND state='open'
      AND request_digest=sha256(convert_to(p_nonce,'UTF8')) AND p_result IN ('success','rejected','conflict');
  RETURN FOUND;
END
$$;
REVOKE ALL ON FUNCTION v2.finish_telegram_poll(v2.id,v2.counter,v2.counter,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.finish_telegram_poll(v2.id,v2.counter,v2.counter,text,text) TO v2_app;

CREATE OR REPLACE FUNCTION v2.reset_telegram_poll(p_bot_id v2.id, p_expected v2.counter, p_target v2.counter, p_reason text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  lane v2.telegram_polls%ROWTYPE;
BEGIN
  -- Check Owner RLS before exposing even the availability of another bot's lock.
  PERFORM 1 FROM v2.telegram_polls WHERE bot_id=p_bot_id;
  IF NOT FOUND THEN RETURN NULL; END IF;
  -- Fence direct SQL callers and the CLI against the poller's session lock.
  IF NOT pg_try_advisory_xact_lock(hashtextextended('telegram-poll:' || p_bot_id,0)) THEN RETURN -1; END IF;
  SELECT * INTO lane FROM v2.telegram_polls p
  WHERE p.bot_id=p_bot_id AND p.next_offset=p_expected
    AND (p.state='conflict' OR (p.state='open' AND p_target=p_expected)) FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;

  INSERT INTO v2.telegram_poll_resets (bot_id,scope_id,epoch,actor_id,principal_id,from_offset,to_offset,reason)
  VALUES (lane.bot_id,lane.scope_id,lane.epoch+1,v2.setting('actor'),v2.setting('principal'),lane.next_offset,p_target,p_reason);
  UPDATE v2.telegram_polls SET state='ready', epoch=lane.epoch+1, next_offset=p_target, request_digest=NULL,
    confirmed_offset=CASE WHEN p_target < lane.next_offset THEN 0 ELSE lane.confirmed_offset END,
    generation=CASE WHEN p_target < lane.next_offset THEN lane.epoch+1 ELSE lane.generation END
  WHERE bot_id=lane.bot_id;
  RETURN lane.epoch+1;
END
$$;
