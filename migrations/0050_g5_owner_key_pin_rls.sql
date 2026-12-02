ALTER TABLE v2.g5_owner_key_pin ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g5_owner_key_pin FORCE ROW LEVEL SECURITY;

CREATE POLICY g5_pin_provision_read ON v2.g5_owner_key_pin
  FOR SELECT TO v2_provision USING (true);
CREATE POLICY g5_pin_provision_insert ON v2.g5_owner_key_pin
  FOR INSERT TO v2_provision WITH CHECK (true);
-- Generic databases do not create the pilot login. Commission grants its SELECT columns.
CREATE POLICY g5_pin_doctor_read ON v2.g5_owner_key_pin
  FOR SELECT USING (current_user = 'g5_doctor');
