ALTER TABLE v2.g5_owner_key_pin ADD COLUMN spki bytea
  CHECK (spki IS NULL OR (octet_length(spki) = 44 AND encode(sha256(spki), 'hex') = spki_digest));

-- Commission can fill an existing digest-only pin once.
GRANT UPDATE (spki) ON v2.g5_owner_key_pin TO v2_provision;
CREATE POLICY g5_pin_provision_backfill ON v2.g5_owner_key_pin
  FOR UPDATE TO v2_provision USING (spki IS NULL) WITH CHECK (spki IS NOT NULL);

-- Generic databases do not have the pilot login.
DO $grant$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'g5_control') THEN
    GRANT USAGE ON SCHEMA v2 TO g5_control;
    GRANT SELECT (singleton, environment_id, spki_digest, spki) ON v2.g5_owner_key_pin TO g5_control;
  END IF;
END
$grant$;

CREATE POLICY g5_pin_control_read ON v2.g5_owner_key_pin
  FOR SELECT USING (current_user = 'g5_control');
