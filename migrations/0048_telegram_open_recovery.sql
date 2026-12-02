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
