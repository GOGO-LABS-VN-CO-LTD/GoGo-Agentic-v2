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
