CREATE TABLE v2.g5_owner_key_pin (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton)
    REFERENCES v2.deployment (singleton),
  environment_id v2.id NOT NULL,
  spki_digest v2.digest NOT NULL
);

REVOKE ALL ON v2.g5_owner_key_pin FROM PUBLIC;
GRANT SELECT, INSERT ON v2.g5_owner_key_pin TO v2_provision;
