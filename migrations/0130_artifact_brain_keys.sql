-- TGP-P1b I6 (#574, tgp1b-brainkey-decision.md, option A): a Brain's artifact key registry. Before this, an artifact's
-- key_id referenced v2.brains(scope_id, brain_id, key_id) and v2.brains.key_id is one UNIQUE value per Brain, so after a
-- snapshot or intake key rotation no artifact sealed under the new active ID could be stored (23503). brains.key_id is
-- now the Brain's initial key ID; v2.brain_keys holds every key ID registered for the Brain, and artifacts reference it.
-- * The initial tuple of every existing Brain is backfilled; a Brain inserted later seeds its initial tuple by trigger,
--   so existing Brain creators are unchanged.
-- * A further key ID is registered only by v2_artifact_key_registrar (NOLOGIN), whose membership belongs to a dedicated
--   commissioning login: never v2_provision (the snapshot writer) nor any runtime, worker or recovery role, so a writer
--   cannot authorize its own key. Registration runs before the keyring's active pointer moves to the new ID.
-- * key_id stays globally UNIQUE: one key ID belongs to exactly one Brain. Readers are unchanged (artifact_read).
-- Forward-only: once an artifact under a registered key commits, the registry, the FK and the key files stay.

LOCK TABLE v2.brains IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE v2.brain_keys (
  scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  key_id v2.id NOT NULL UNIQUE,
  PRIMARY KEY (scope_id, brain_id, key_id),
  FOREIGN KEY (scope_id, brain_id) REFERENCES v2.brains (scope_id, brain_id)
);

-- brains has forced RLS: the backfill must see every Brain.
CREATE POLICY brain_key_backfill ON v2.brains FOR SELECT TO v2_owner USING (true);
INSERT INTO v2.brain_keys (scope_id, brain_id, key_id) SELECT scope_id, brain_id, key_id FROM v2.brains;
DROP POLICY brain_key_backfill ON v2.brains;

ALTER TABLE v2.brain_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY seed_initial_key ON v2.brain_keys FOR INSERT TO v2_owner WITH CHECK (true);
-- Referential checks of v2.artifacts run as this table's owner and see only rows its policies allow (forced RLS also
-- binds the owner): without an owner SELECT policy every artifact insert and the FK validation below fail 23503.
-- v2_owner is the migrator and definer owner, not a runtime, writer or recovery login.
CREATE POLICY referential_check ON v2.brain_keys FOR SELECT TO v2_owner USING (true);
CREATE POLICY register_key ON v2.brain_keys FOR INSERT TO v2_artifact_key_registrar WITH CHECK (true);
CREATE POLICY verify_registration ON v2.brain_keys FOR SELECT TO v2_artifact_key_registrar USING (true);
GRANT USAGE ON SCHEMA v2 TO v2_artifact_key_registrar;
GRANT SELECT, INSERT ON v2.brain_keys TO v2_artifact_key_registrar;

CREATE FUNCTION v2.seed_initial_brain_key() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
BEGIN
  INSERT INTO v2.brain_keys (scope_id, brain_id, key_id) VALUES (NEW.scope_id, NEW.brain_id, NEW.key_id);
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION v2.seed_initial_brain_key() FROM PUBLIC;
CREATE TRIGGER seed_initial_brain_key AFTER INSERT ON v2.brains
  FOR EACH ROW EXECUTE FUNCTION v2.seed_initial_brain_key();

ALTER TABLE v2.artifacts ADD CONSTRAINT artifacts_brain_key_fk
  FOREIGN KEY (scope_id, brain_id, key_id) REFERENCES v2.brain_keys (scope_id, brain_id, key_id);
ALTER TABLE v2.artifacts DROP CONSTRAINT artifacts_scope_id_brain_id_key_id_fkey;
