-- Run as v2_owner after the cluster roles and vector extension are provisioned.
CREATE SCHEMA v2 AUTHORIZATION v2_owner;
REVOKE ALL ON SCHEMA v2 FROM PUBLIC;
GRANT USAGE ON SCHEMA v2 TO v2_app, v2_policy, v2_provision, v2_recovery;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER DEFAULT PRIVILEGES FOR ROLE v2_owner IN SCHEMA v2 REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE DOMAIN v2.id AS text CHECK (VALUE ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$');
CREATE DOMAIN v2.digest AS text CHECK (VALUE ~ '^[0-9a-f]{64}$');
CREATE DOMAIN v2.counter AS bigint CHECK (VALUE BETWEEN 0 AND 9007199254740991);

CREATE FUNCTION v2.scope_key(kind text, root text, workspace text, product text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT kind || '|' || root || '|' || workspace || '|' || product
$$;

CREATE FUNCTION v2.json_scope(body jsonb) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT v2.scope_key(body->>'kind', COALESCE(body->>'organizationId', body->>'personalDomainId'),
                      COALESCE(body->>'workspaceId', ''), COALESCE(body->>'productId', ''))
$$;

CREATE TABLE v2.scopes (
  root_kind text NOT NULL CHECK (root_kind IN ('organization', 'personal_domain')),
  root_id v2.id NOT NULL,
  workspace text NOT NULL DEFAULT '' CHECK (workspace = '' OR workspace::v2.id IS NOT NULL),
  product text NOT NULL DEFAULT '' CHECK (product = '' OR product::v2.id IS NOT NULL),
  scope_id text GENERATED ALWAYS AS (v2.scope_key(root_kind, root_id, workspace, product)) STORED PRIMARY KEY,
  parent_id text GENERATED ALWAYS AS (
    CASE WHEN product <> '' THEN v2.scope_key(root_kind, root_id, workspace, '')
         WHEN workspace <> '' THEN v2.scope_key(root_kind, root_id, '', '') END
  ) STORED REFERENCES v2.scopes(scope_id),
  CHECK (root_kind <> 'personal_domain' OR (workspace = '' AND product = '')),
  CHECK (product = '' OR workspace <> ''),
  UNIQUE (root_kind, root_id, workspace, product)
);

CREATE TABLE v2.memberships (
  scope_id text NOT NULL REFERENCES v2.scopes,
  principal_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  role text NOT NULL CHECK (role IN ('owner','admin','employee','specialist','external_agent','service')),
  active boolean NOT NULL DEFAULT true,
  epoch v2.counter NOT NULL,
  purposes v2.id[] NOT NULL,
  privileges text[] NOT NULL CHECK (privileges <@ ARRAY[
    'read','export','brain_write','goal_read','command','jobs','dispatch','finance'
  ]),
  PRIMARY KEY (scope_id, principal_id),
  UNIQUE (scope_id, principal_id, actor_id)
);

-- One conservative admission fence covers all roots. It is closed on a fresh install.
CREATE TABLE v2.recovery_gate (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  is_open boolean NOT NULL DEFAULT false,
  pending jsonb,
  restore_required boolean NOT NULL DEFAULT false CHECK (NOT restore_required OR NOT is_open),
  watermark v2.counter NOT NULL DEFAULT 0,
  head v2.digest NOT NULL DEFAULT repeat('0', 64)
);
INSERT INTO v2.recovery_gate DEFAULT VALUES;

CREATE TABLE v2.denials (
  sequence v2.counter PRIMARY KEY CHECK (sequence > 0),
  command_id v2.id NOT NULL UNIQUE,
  scope_id text NOT NULL REFERENCES v2.scopes,
  kind text NOT NULL CHECK (kind IN ('revoke_grant','tombstone_document')),
  brain_id v2.id,
  target_id v2.id NOT NULL,
  entry_hash v2.digest NOT NULL,
  CHECK ((kind = 'tombstone_document') = (brain_id IS NOT NULL))
);
CREATE INDEX denials_target ON v2.denials (scope_id, kind, target_id, brain_id);

CREATE FUNCTION v2.setting(name text) RETURNS text LANGUAGE sql STABLE STRICT
AS $$ SELECT NULLIF(pg_catalog.current_setting('v2.' || name, true), '') $$;

CREATE FUNCTION v2.selected_scope() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT v2.scope_key(v2.setting('root_kind'), v2.setting('root_id'),
    COALESCE(v2.setting('workspace'), ''), COALESCE(v2.setting('product'), ''))
$$;

CREATE FUNCTION v2.lock_open_gate(watermark text, head_hash text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT COALESCE((SELECT is_open AND watermark::text = $1 AND head = $2
                   FROM v2.recovery_gate WHERE singleton FOR SHARE), false)
$$;
-- Own the lock helper with the recovery role, which can lock but cannot read tenant content.
GRANT CREATE ON SCHEMA v2 TO v2_recovery;
ALTER FUNCTION v2.lock_open_gate(text, text) OWNER TO v2_recovery;
REVOKE CREATE ON SCHEMA v2 FROM v2_recovery;
REVOKE ALL ON FUNCTION v2.lock_open_gate(text, text) FROM PUBLIC;

CREATE FUNCTION v2.binding(privilege text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT EXISTS (
    SELECT 1 FROM v2.memberships m CROSS JOIN v2.recovery_gate r
    WHERE m.scope_id = v2.selected_scope() AND m.active
      AND m.actor_id = v2.setting('actor') AND m.principal_id = v2.setting('principal')
      AND m.role = v2.setting('role') AND m.epoch::text = v2.setting('epoch')
      AND v2.setting('purpose') = ANY(m.purposes) AND privilege = ANY(m.privileges)
      AND r.is_open AND r.watermark::text = v2.setting('watermark') AND r.head = v2.setting('head')
  )
$$;
ALTER FUNCTION v2.binding(text) OWNER TO v2_policy;

CREATE FUNCTION v2.owned(row_scope text, privilege text) RETURNS boolean
LANGUAGE sql STABLE AS $$ SELECT row_scope = v2.selected_scope() AND v2.binding(privilege) $$;

ALTER TABLE v2.scopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.scopes FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.denials ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.denials FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_lookup ON v2.scopes FOR SELECT TO v2_policy USING (true);
CREATE POLICY membership_lookup ON v2.memberships FOR SELECT TO v2_policy USING (true);
CREATE POLICY scope_provision ON v2.scopes TO v2_provision USING (true) WITH CHECK (true);
CREATE POLICY membership_provision ON v2.memberships TO v2_provision USING (true) WITH CHECK (true);
CREATE POLICY denial_lookup ON v2.denials FOR SELECT TO v2_policy, v2_recovery USING (true);
CREATE POLICY denial_append ON v2.denials FOR INSERT TO v2_recovery WITH CHECK (true);
GRANT SELECT ON v2.scopes, v2.memberships, v2.recovery_gate, v2.denials TO v2_policy;
GRANT SELECT, INSERT ON v2.scopes, v2.memberships TO v2_provision;
GRANT UPDATE (active, epoch, purposes, privileges) ON v2.memberships TO v2_provision;
GRANT SELECT, UPDATE ON v2.recovery_gate TO v2_recovery;
GRANT SELECT, INSERT ON v2.denials TO v2_recovery;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA v2 TO v2_app, v2_policy, v2_provision, v2_recovery;

CREATE FUNCTION v2.product_scope(value text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT EXISTS (SELECT 1 FROM v2.scopes WHERE scope_id = value AND product <> '')
$$;
ALTER FUNCTION v2.product_scope(text) OWNER TO v2_policy;
GRANT EXECUTE ON FUNCTION v2.product_scope(text) TO v2_app, v2_provision;
