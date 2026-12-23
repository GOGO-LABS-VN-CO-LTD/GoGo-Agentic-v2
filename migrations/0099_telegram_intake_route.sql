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
