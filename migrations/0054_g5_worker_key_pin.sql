CREATE TABLE v2.g5_worker_key_pin (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton)
    REFERENCES v2.deployment (singleton),
  environment_id v2.id NOT NULL,
  spki_digest v2.digest NOT NULL,
  spki bytea CHECK (spki IS NULL OR (octet_length(spki) = 44 AND encode(sha256(spki), 'hex') = spki_digest))
);

REVOKE ALL ON v2.g5_worker_key_pin FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (spki) ON v2.g5_worker_key_pin TO v2_provision;
ALTER TABLE v2.g5_worker_key_pin ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_worker_key_pin FORCE ROW LEVEL SECURITY;

CREATE POLICY g5_worker_pin_provision_read ON v2.g5_worker_key_pin
  FOR SELECT TO v2_provision USING (true);
CREATE POLICY g5_worker_pin_provision_insert ON v2.g5_worker_key_pin
  FOR INSERT TO v2_provision WITH CHECK (
    environment_id = (SELECT d.environment_id FROM v2.deployment d WHERE d.singleton)
  );
CREATE POLICY g5_worker_pin_provision_backfill ON v2.g5_worker_key_pin
  FOR UPDATE TO v2_provision USING (spki IS NULL) WITH CHECK (spki IS NOT NULL);
CREATE POLICY g5_worker_pin_pilot_read ON v2.g5_worker_key_pin
  FOR SELECT USING (current_user IN ('g5_doctor', 'g5_exec_app'));

-- Generic databases need neither pilot login.
DO $grant$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'g5_doctor') THEN
    GRANT SELECT (singleton, environment_id, spki_digest) ON v2.g5_worker_key_pin TO g5_doctor;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'g5_exec_app') THEN
    GRANT SELECT (singleton, environment_id, spki_digest) ON v2.g5_worker_key_pin TO g5_exec_app;
  END IF;
END
$grant$;
