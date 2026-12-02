CREATE TABLE v2.skill_versions (
  scope_id text NOT NULL REFERENCES v2.scopes CHECK (v2.product_scope(scope_id)),
  skill_digest v2.digest NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  PRIMARY KEY (scope_id, skill_digest)
);

ALTER TABLE v2.skill_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.skill_versions FORCE ROW LEVEL SECURITY;

-- Preserve pins already recorded before the registry existed. Future plans do not publish skills.
LOCK TABLE v2.plan_versions IN SHARE MODE;
CREATE POLICY skill_pin_backfill ON v2.plan_versions FOR SELECT TO v2_owner USING (true);
CREATE POLICY skill_version_backfill ON v2.skill_versions FOR INSERT TO v2_owner WITH CHECK (true);
INSERT INTO v2.skill_versions (scope_id, skill_digest)
SELECT DISTINCT scope_id, pin.value::v2.digest
FROM v2.plan_versions CROSS JOIN LATERAL jsonb_array_elements_text(body->'skillDigests') AS pin(value);
DROP POLICY skill_version_backfill ON v2.skill_versions;
DROP POLICY skill_pin_backfill ON v2.plan_versions;

CREATE POLICY skill_version_read ON v2.skill_versions FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'));
CREATE POLICY skill_version_provision ON v2.skill_versions TO v2_provision
  USING (true) WITH CHECK (true);
GRANT SELECT ON v2.skill_versions TO v2_app;
GRANT SELECT, INSERT (scope_id, skill_digest), UPDATE (enabled) ON v2.skill_versions TO v2_provision;

-- Use the same row that disable updates. Hold the lock until the caller commits start.
CREATE POLICY skill_version_lock_read ON v2.skill_versions FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'dispatch'));
CREATE POLICY skill_version_lock ON v2.skill_versions FOR UPDATE TO v2_owner
  USING (v2.owned(scope_id,'dispatch')) WITH CHECK (false);
CREATE FUNCTION v2.lock_skill_version(pin v2.digest) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2 AS $$
  SELECT enabled FROM v2.skill_versions
  WHERE scope_id=v2.selected_scope() AND skill_digest=pin AND v2.owned(scope_id,'dispatch')
  FOR SHARE
$$;
REVOKE ALL ON FUNCTION v2.lock_skill_version(v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_skill_version(v2.digest) TO v2_app;
