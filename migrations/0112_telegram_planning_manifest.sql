-- TGP-P1b step 2 §2 (#574): the Owner-signed planning manifest of one production Telegram route. The installer
-- (v2_provision) verifies the signature against the deployment's pinned Owner key and writes the next revision; a
-- revision at or below one already installed for the route is refused, so a rollback cannot be replayed. Rows are
-- append-only. The reasoning worker reads the current pin only through v2.telegram_planning_manifest(), which
-- returns it only while its signer is still the pinned Owner key and only to a `command` member of the Product.
CREATE TABLE v2.telegram_planning_manifests (
  environment_id v2.id NOT NULL,
  route_id v2.id NOT NULL REFERENCES v2.telegram_intake_routes,
  scope_id text NOT NULL REFERENCES v2.scopes,
  revision bigint NOT NULL CHECK (revision >= 1),
  manifest_digest v2.digest NOT NULL,
  signer_digest v2.digest NOT NULL,
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
  installed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (environment_id, route_id, revision),
  UNIQUE (environment_id, route_id, manifest_digest)
);
ALTER TABLE v2.telegram_planning_manifests ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_planning_manifests FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.telegram_planning_manifests FROM PUBLIC;
GRANT SELECT, INSERT ON v2.telegram_planning_manifests TO v2_provision;
CREATE POLICY telegram_planning_manifest_provision_read ON v2.telegram_planning_manifests FOR SELECT TO v2_provision
  USING (true);
-- The row names the route's own environment and Product, and the deployment's pinned Owner key as its signer.
CREATE POLICY telegram_planning_manifest_install ON v2.telegram_planning_manifests FOR INSERT TO v2_provision
  WITH CHECK (
    EXISTS (SELECT 1 FROM v2.telegram_intake_routes r WHERE r.route_id = telegram_planning_manifests.route_id AND r.active
      AND (r.environment_id, r.scope_id) = (telegram_planning_manifests.environment_id, telegram_planning_manifests.scope_id))
    AND EXISTS (SELECT 1 FROM v2.g5_owner_key_pin k WHERE k.singleton
      AND (k.environment_id, k.spki_digest) = (telegram_planning_manifests.environment_id, telegram_planning_manifests.signer_digest))
  );

-- No rollback: a new row must carry a revision above every installed revision of its route. Serialized per route.
CREATE FUNCTION v2.telegram_planning_manifest_forward() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('telegram-planning-manifest:' || NEW.environment_id || ':' || NEW.route_id, 0));
  IF EXISTS (SELECT 1 FROM v2.telegram_planning_manifests m
      WHERE (m.environment_id, m.route_id) = (NEW.environment_id, NEW.route_id) AND m.revision >= NEW.revision) THEN
    RAISE EXCEPTION 'planning_manifest_rollback' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER telegram_planning_manifest_forward BEFORE INSERT ON v2.telegram_planning_manifests
  FOR EACH ROW EXECUTE FUNCTION v2.telegram_planning_manifest_forward();
REVOKE ALL ON FUNCTION v2.telegram_planning_manifest_forward() FROM PUBLIC;

GRANT SELECT ON v2.telegram_planning_manifests TO v2_policy;
CREATE POLICY telegram_planning_manifest_policy_read ON v2.telegram_planning_manifests FOR SELECT TO v2_policy
  USING (environment_id = v2.setting('environment'));

GRANT CREATE ON SCHEMA v2 TO v2_policy;
-- The latest revision of the route in the caller's environment and selected Product, for a `command` member, and only
-- while the deployment's Owner pin is still the key that signed it. The highest revision is chosen first and its signer
-- checked after, so pinning an earlier key again never resurrects an older revision: it returns nothing.
CREATE FUNCTION v2.telegram_planning_manifest(route text)
  RETURNS TABLE (revision bigint, manifest_digest text, signer_digest text, body jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT latest.revision, latest.manifest_digest::text, latest.signer_digest::text, latest.body
  FROM (SELECT m.environment_id, m.revision, m.manifest_digest, m.signer_digest, m.body
    FROM v2.telegram_planning_manifests m
    WHERE m.environment_id = v2.setting('environment') AND m.route_id = route AND v2.owned(m.scope_id, 'command')
    ORDER BY m.revision DESC LIMIT 1) latest
  JOIN v2.g5_owner_key_pin k ON k.environment_id = latest.environment_id AND k.spki_digest = latest.signer_digest
$$;
ALTER FUNCTION v2.telegram_planning_manifest(text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_manifest(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_manifest(text) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
