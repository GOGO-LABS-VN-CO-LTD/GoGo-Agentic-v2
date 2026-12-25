-- The poll cursor and the pending attempt commit together. Only the scoped poll
-- operator can finish that attempt, once, without changing any other column.
ALTER TABLE v2.telegram_updates DROP CONSTRAINT telegram_updates_check,
  ADD CHECK ((disposition = 'command' AND goal_id IS NOT NULL AND command_id IS NOT NULL AND event_id IS NOT NULL)
    OR (disposition IN ('bot_origin','rejected','reply','reply_pending','blocked_before_send','send_rejected')
      AND goal_id IS NULL AND command_id IS NULL AND event_id IS NULL));

CREATE POLICY telegram_reply_start ON v2.telegram_updates FOR INSERT TO v2_app
  WITH CHECK (disposition = 'reply_pending' AND v2.telegram_poll_operator(scope_id,bot_id));
CREATE POLICY telegram_reply_insert_guard ON v2.telegram_updates AS RESTRICTIVE FOR INSERT TO v2_app
  WITH CHECK (disposition IN ('bot_origin','rejected','reply','command')
    OR (disposition = 'reply_pending' AND v2.telegram_poll_operator(scope_id,bot_id)));

CREATE POLICY telegram_reply_finish ON v2.telegram_updates FOR UPDATE TO v2_app
  USING (v2.telegram_poll_operator(scope_id,bot_id));
-- Also restrict the pre-existing permissive Owner policy for this new UPDATE privilege.
CREATE POLICY telegram_reply_finish_guard ON v2.telegram_updates AS RESTRICTIVE FOR UPDATE TO v2_app
  USING (disposition = 'reply_pending' AND v2.telegram_poll_operator(scope_id,bot_id))
  WITH CHECK (disposition IN ('reply','blocked_before_send','send_rejected') AND v2.telegram_poll_operator(scope_id,bot_id));
GRANT UPDATE (disposition) ON v2.telegram_updates TO v2_app;
