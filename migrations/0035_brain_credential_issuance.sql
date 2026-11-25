-- G4 PR-D/D2. Receipt binding and turn-settlement fence.
-- Service logins are provisioned separately. This migration grants no login access.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname = 'v2_brain_receipt_definer' AND NOT rolcanlogin AND NOT rolsuper
      AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication
  ) OR NOT pg_has_role('v2_owner', 'v2_brain_receipt_definer', 'MEMBER')
    OR EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname <> 'v2_brain_receipt_definer'
        AND pg_has_role('v2_brain_receipt_definer', r.oid, 'MEMBER')
    ) THEN
    RAISE EXCEPTION 'brain_receipt_role_not_hardened' USING ERRCODE = '42501';
  END IF;
END
$$;

GRANT USAGE, CREATE ON SCHEMA v2 TO v2_brain_receipt_definer;
GRANT EXECUTE ON FUNCTION v2.setting(text), v2.selected_scope(), v2.binding(text),
  v2.record_policy_allow(jsonb,text,text,jsonb,jsonb), v2.brain_registry_canonical_json(jsonb)
  TO v2_brain_receipt_definer;
GRANT EXECUTE ON FUNCTION v2.live_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text,text)
  TO v2_brain_receipt_definer;

CREATE TYPE v2.brain_read_invocation AS (
  environment_id v2.id, caller_scope_id text, goal_id v2.id,
  workflow_id text, run_id text, activity_id text, attempt integer,
  participant_id v2.id, delivery_attempt_id v2.id, brain_scope_id text, brain_id v2.id
);

CREATE FUNCTION v2.brain_invocation_bytes_v1(i v2.brain_read_invocation) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  result bytea := convert_to('gogo.brain.read.invocation.v1', 'UTF8') || decode('00', 'hex');
  item text;
  bytes bytea;
  index integer := 0;
BEGIN
  IF (i.attempt > 0 AND char_length(i.workflow_id) BETWEEN 1 AND 256
      AND char_length(i.run_id) BETWEEN 1 AND 256 AND char_length(i.activity_id) BETWEEN 1 AND 256
      AND i.caller_scope_id ~ '^organization[|][A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}[|][A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}[|][A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
      AND i.brain_scope_id ~ '^organization[|][A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}[|]([|]|[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}[|]([A-Za-z0-9][A-Za-z0-9_.:/-]{0,127})?)$') IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_read_invocation_invalid' USING ERRCODE = '22023';
  END IF;
  FOREACH item IN ARRAY ARRAY[i.environment_id::text, i.caller_scope_id, i.goal_id::text,
    i.workflow_id, i.run_id, i.activity_id, i.participant_id::text, i.delivery_attempt_id::text,
    i.brain_scope_id, i.brain_id::text]
  LOOP
    IF item IS NULL THEN
      RAISE EXCEPTION 'brain_read_invocation_invalid' USING ERRCODE = '22023';
    END IF;
    IF index = 6 THEN result := result || int4send(i.attempt); END IF;
    bytes := convert_to(item, 'UTF8');
    result := result || int4send(octet_length(bytes)) || bytes;
    index := index + 1;
  END LOOP;
  RETURN result;
END
$$;
REVOKE ALL ON FUNCTION v2.brain_invocation_bytes_v1(v2.brain_read_invocation) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_invocation_bytes_v1(v2.brain_read_invocation) TO v2_brain_receipt_definer;

CREATE FUNCTION v2.brain_invocation_digest_v1(i v2.brain_read_invocation) RETURNS v2.digest
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT encode(sha256(v2.brain_invocation_bytes_v1(i)), 'hex')::v2.digest
$$;
REVOKE ALL ON FUNCTION v2.brain_invocation_digest_v1(v2.brain_read_invocation) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_invocation_digest_v1(v2.brain_read_invocation) TO v2_brain_receipt_definer;

-- The deployment DB administrator provisions the login and binds it to one workload.
CREATE TABLE v2.brain_read_worker_logins (
  login_name name PRIMARY KEY,
  environment_id v2.id NOT NULL,
  workload_id v2.id NOT NULL UNIQUE
);
ALTER TABLE v2.brain_read_worker_logins ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_read_worker_logins FORCE ROW LEVEL SECURITY;
CREATE POLICY brain_read_worker_self ON v2.brain_read_worker_logins FOR SELECT TO v2_brain_receipt_definer
  USING (login_name = session_user);
CREATE POLICY brain_read_worker_manage ON v2.brain_read_worker_logins TO v2_owner USING (true) WITH CHECK (true);
GRANT SELECT (login_name, environment_id) ON v2.brain_read_worker_logins TO v2_brain_receipt_definer;

ALTER TABLE v2.policy_decisions ADD COLUMN brain_read_xid xid8;
CREATE FUNCTION v2.stamp_brain_read_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  NEW.brain_read_xid := NULL;
  IF NEW.operation = 'evidence.read' AND NEW.outcome = 'allow' AND NEW.binding_kind = 'read'
      AND NEW.channel = 'worker' AND EXISTS (
        SELECT 1 FROM v2.brain_read_worker_logins worker
        WHERE worker.login_name = session_user AND worker.environment_id = NEW.environment_id
      ) THEN
    NEW.brain_read_xid := pg_current_xact_id();
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION v2.stamp_brain_read_receipt() OWNER TO v2_brain_receipt_definer;
REVOKE ALL ON FUNCTION v2.stamp_brain_read_receipt() FROM PUBLIC;
CREATE TRIGGER stamp_brain_read_receipt BEFORE INSERT ON v2.policy_decisions
  FOR EACH ROW EXECUTE FUNCTION v2.stamp_brain_read_receipt();

CREATE TABLE v2.brain_read_receipt_bindings (
  decision_id v2.digest PRIMARY KEY REFERENCES v2.policy_decisions(decision_id),
  invocation_digest_v1 v2.digest NOT NULL
);
ALTER TABLE v2.brain_read_receipt_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_read_receipt_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY brain_read_receipt_written_here ON v2.policy_decisions FOR SELECT TO v2_brain_receipt_definer
  USING (operation = 'evidence.read' AND outcome = 'allow' AND binding_kind = 'read'
    AND channel = 'worker' AND brain_read_xid = pg_current_xact_id_if_assigned()
    AND environment_id = v2.setting('environment') AND scope_id = v2.selected_scope()
    AND actor_id = v2.setting('actor') AND principal_id = v2.setting('principal') AND role = v2.setting('role')
    AND session_id = v2.setting('session') AND policy_digest = v2.setting('policy')
    AND deny_watermark::text = v2.setting('watermark'));
GRANT SELECT (decision_id) ON v2.policy_decisions TO v2_brain_receipt_definer;
CREATE POLICY brain_read_receipt_binding_append ON v2.brain_read_receipt_bindings
  FOR INSERT TO v2_brain_receipt_definer
  WITH CHECK (EXISTS (SELECT 1 FROM v2.policy_decisions d
    WHERE d.decision_id = brain_read_receipt_bindings.decision_id));
GRANT INSERT (decision_id, invocation_digest_v1) ON v2.brain_read_receipt_bindings TO v2_brain_receipt_definer;

CREATE FUNCTION v2.record_brain_read_allow(receipt jsonb, grant_ref jsonb, i v2.brain_read_invocation)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  invocation_digest v2.digest := v2.brain_invocation_digest_v1(i);
  brain_scope jsonb := jsonb_strip_nulls(jsonb_build_object('version',1,'kind','organization',
    'organizationId', split_part(i.brain_scope_id,'|',2),
    'workspaceId', NULLIF(split_part(i.brain_scope_id,'|',3),''),
    'productId', NULLIF(split_part(i.brain_scope_id,'|',4),'')));
  target jsonb := jsonb_build_object('scope',brain_scope,'kind','brain','resourceId',i.brain_id);
  temporal jsonb := jsonb_build_object('workflowId',i.workflow_id,'runId',i.run_id,
    'activityId',i.activity_id,'attempt',i.attempt);
  correlation jsonb := jsonb_build_object('temporal',temporal,'participantId',i.participant_id,
    'brain',i.brain_id,'brainScope',brain_scope);
  request jsonb := jsonb_build_object('version',1,'operation','evidence.read','resource',target,'purpose','reason',
    'correlationId',receipt->>'correlationId','grant',grant_ref - 'scopeId','approval',NULL,'expectedRevision',NULL);
BEGIN
  IF (invocation_digest IS NOT NULL AND i.environment_id = v2.setting('environment')
      AND i.caller_scope_id = v2.selected_scope() AND v2.binding('read')
      AND v2.setting('channel') = 'worker' AND v2.setting('action') = 'read' AND v2.setting('purpose') = 'reason'
      AND v2.setting('role') IN ('specialist','external_agent','service')
      AND (i.participant_id LIKE 'builder:%' OR i.participant_id ~ '^critic:[0-9a-f]{64}$')
      AND split_part(i.caller_scope_id,'|',2) = split_part(i.brain_scope_id,'|',2)
      AND (split_part(i.brain_scope_id,'|',3) = '' OR i.brain_scope_id = i.caller_scope_id)
      AND jsonb_typeof(grant_ref) = 'object' AND grant_ref->>'grantId' IS NOT NULL
      AND jsonb_typeof(grant_ref->'revision') = 'number' AND jsonb_typeof(grant_ref->'revokeEpoch') = 'number'
      AND grant_ref->>'scopeId' = i.brain_scope_id
      AND EXISTS (SELECT 1 FROM v2.brain_read_worker_logins worker
        WHERE worker.login_name = session_user AND worker.environment_id = i.environment_id)
      AND v2.setting('session') = encode(sha256(convert_to(v2.brain_registry_canonical_json(temporal),'UTF8')),'hex')
      AND receipt->>'correlationId' = encode(sha256(convert_to(v2.brain_registry_canonical_json(correlation),'UTF8')),'hex')
      AND receipt->>'requestDigest' = encode(sha256(convert_to(v2.brain_registry_canonical_json(request),'UTF8')),'hex')
      AND receipt->>'targetDigest' = encode(sha256(convert_to(v2.brain_registry_canonical_json(target),'UTF8')),'hex')
  ) IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_not_authorized' USING ERRCODE = '42501';
  END IF;
  IF v2.live_grant(i.brain_scope_id, grant_ref->>'grantId', (grant_ref->>'revision')::bigint,
    (grant_ref->>'revokeEpoch')::bigint, v2.setting('actor'), v2.setting('principal'), i.caller_scope_id,
    'brain', i.brain_id, 'read', 'reason') IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_allow_not_authorized' USING ERRCODE = '42501';
  END IF;
  PERFORM v2.record_policy_allow(receipt, 'evidence.read', 'read', '{"kind":"read"}'::jsonb, grant_ref);
  INSERT INTO v2.brain_read_receipt_bindings (decision_id, invocation_digest_v1)
    VALUES (receipt->>'decisionId', invocation_digest);
END
$$;
ALTER FUNCTION v2.record_brain_read_allow(jsonb,jsonb,v2.brain_read_invocation) OWNER TO v2_brain_receipt_definer;
REVOKE ALL ON FUNCTION v2.record_brain_read_allow(jsonb,jsonb,v2.brain_read_invocation) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_brain_read_allow(jsonb,jsonb,v2.brain_read_invocation) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_brain_receipt_definer;

CREATE FUNCTION v2.lock_brain_read_turn(scope_id text, goal_id v2.id, workflow_id text,
  run_id text, activity_id text, attempt integer, participant_id v2.id)
RETURNS void LANGUAGE sql VOLATILE STRICT SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT pg_advisory_xact_lock(hashtextextended(v2.brain_registry_canonical_json(
    jsonb_build_array('gogo.brain.turn.v1', scope_id, goal_id, workflow_id, run_id, activity_id, attempt, participant_id)), 0))
$$;
REVOKE ALL ON FUNCTION v2.lock_brain_read_turn(text,v2.id,text,text,text,integer,v2.id) FROM PUBLIC;

CREATE FUNCTION v2.lock_settling_brain_turn() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM v2.lock_brain_read_turn(NEW.scope_id, NEW.goal_id, NEW.workflow_id, NEW.run_id, NEW.activity_id,
    NEW.attempt, NEW.participant_id);
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION v2.lock_settling_brain_turn() FROM PUBLIC;
CREATE TRIGGER lock_settling_brain_turn BEFORE INSERT ON v2.brain_turn_records
  FOR EACH ROW EXECUTE FUNCTION v2.lock_settling_brain_turn();

-- Empty on fresh installs and upgrades. Only the inventory loader may append.
CREATE TABLE v2.brain_first_issuance_inventory (
  inventory_digest v2.digest NOT NULL,
  environment_id v2.id NOT NULL,
  caller_scope_id text NOT NULL,
  brain_scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  generation v2.counter NOT NULL,
  provider_instance v2.id NOT NULL,
  dataset_id uuid NOT NULL,
  principal_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  credential_epoch v2.counter NOT NULL,
  grant_id v2.id NOT NULL,
  grant_revision v2.counter NOT NULL,
  grant_epoch v2.counter NOT NULL,
  provision_command_id v2.id NOT NULL,
  provision_command_digest v2.digest NOT NULL,
  native_subject_digest v2.digest NOT NULL UNIQUE,
  PRIMARY KEY (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,credential_epoch)
);
ALTER TABLE v2.brain_first_issuance_inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_first_issuance_inventory FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
  entry text;
BEGIN
  FOREACH entry IN ARRAY ARRAY['v2_brain_issuance_definer','v2_brain_inventory_definer','v2_brain_inventory_verifier',
    'v2_brain_broker','v2_brain_ingress'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = entry
      AND NOT r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls
      AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication)
      OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname <> entry AND pg_has_role(entry,r.oid,'MEMBER'))
    THEN
      RAISE EXCEPTION 'brain_issuance_role_not_hardened' USING ERRCODE = '42501';
    END IF;
  END LOOP;
  IF EXISTS (
    SELECT 1 FROM unnest(ARRAY['v2_app','v2_runtime_admin','v2_policy','v2_provision','v2_recovery',
      'v2_registry_controller','v2_credential_provisioner','v2_registry_audit',
      'v2_registry_route_writer','v2_registry_credential_writer','v2_brain_broker','v2_brain_ingress']) entry(role_name)
    CROSS JOIN unnest(ARRAY['v2_brain_receipt_definer','v2_brain_issuance_definer',
      'v2_brain_inventory_definer','v2_brain_inventory_verifier']) privileged(role_name)
    WHERE pg_has_role(entry.role_name,privileged.role_name,'MEMBER')
  ) THEN
    RAISE EXCEPTION 'brain_issuance_runtime_membership' USING ERRCODE = '42501';
  END IF;
  IF NOT pg_has_role('v2_owner','v2_brain_issuance_definer','MEMBER')
    OR NOT pg_has_role('v2_owner','v2_brain_inventory_definer','MEMBER') THEN
    RAISE EXCEPTION 'brain_issuance_owner_membership_missing' USING ERRCODE = '42501';
  END IF;
END
$$;

-- The verifier login is provisioned separately and may inherit only this entry role.
GRANT USAGE ON SCHEMA v2 TO v2_brain_inventory_definer, v2_brain_inventory_verifier;
GRANT CREATE ON SCHEMA v2 TO v2_brain_inventory_definer;

CREATE TABLE v2.brain_inventory_receipts (
  proof_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  environment_id v2.id NOT NULL,
  inventory_digest v2.digest NOT NULL,
  row_count bigint NOT NULL CHECK (row_count BETWEEN 0 AND 4294967295),
  key_id v2.digest NOT NULL,
  signature bytea NOT NULL CHECK (octet_length(signature) = 64),
  verifier_login name NOT NULL,
  incarnation v2.counter NOT NULL CHECK (incarnation > 0),
  journal_sequence v2.counter NOT NULL,
  journal_hash v2.digest NOT NULL,
  challenge uuid NOT NULL,
  UNIQUE (challenge,environment_id,inventory_digest,key_id)
);
ALTER TABLE v2.brain_inventory_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_inventory_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY brain_inventory_receipt_read ON v2.brain_inventory_receipts
  FOR SELECT TO v2_brain_inventory_definer,v2_owner USING (true);
CREATE POLICY brain_inventory_receipt_append ON v2.brain_inventory_receipts
  FOR INSERT TO v2_brain_inventory_definer
  WITH CHECK (current_user = 'v2_brain_inventory_definer' AND verifier_login = session_user);
GRANT SELECT,INSERT ON v2.brain_inventory_receipts TO v2_brain_inventory_definer;

CREATE POLICY brain_inventory_loader_read ON v2.brain_first_issuance_inventory
  FOR SELECT TO v2_brain_inventory_definer,v2_owner USING (true);
CREATE POLICY brain_inventory_loader_append ON v2.brain_first_issuance_inventory
  FOR INSERT TO v2_brain_inventory_definer WITH CHECK (current_user = 'v2_brain_inventory_definer');
GRANT SELECT,INSERT ON v2.brain_first_issuance_inventory TO v2_brain_inventory_definer;
CREATE POLICY brain_inventory_loader_environment ON v2.deployment
  FOR SELECT TO v2_brain_inventory_definer,v2_owner USING (true);
GRANT SELECT (environment_id) ON v2.deployment TO v2_brain_inventory_definer;

ALTER TABLE v2.recovery_gate
  ADD COLUMN brain_inventory_challenge uuid,
  ADD COLUMN brain_inventory_proof_id uuid REFERENCES v2.brain_inventory_receipts,
  ADD COLUMN brain_inventory_stage_xid xid8,
  ADD COLUMN brain_inventory_confirmation_digest v2.digest,
  -- Only deployment administration can activate an acknowledged receipt. Restore never sets this field.
  ADD COLUMN brain_issuance_proof_id uuid REFERENCES v2.brain_inventory_receipts;
GRANT SELECT ON v2.recovery_gate TO v2_brain_inventory_definer;

CREATE FUNCTION v2.lock_brain_inventory_gate() RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog,v2,pg_temp AS $$
  SELECT NOT is_open AND restore_required AND pending IS NULL AND brain_inventory_challenge IS NOT NULL
  FROM v2.recovery_gate WHERE singleton FOR UPDATE
$$;
REVOKE ALL ON FUNCTION v2.lock_brain_inventory_gate() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_brain_inventory_gate()
  TO v2_brain_inventory_verifier,v2_brain_inventory_definer;

CREATE TYPE v2.brain_inventory_row AS (
  environment_id v2.id, caller_scope_id text, brain_scope_id text, brain_id v2.id, generation v2.counter,
  provider_instance v2.id, dataset_id uuid, principal_id v2.id, actor_id v2.id, credential_epoch v2.counter,
  grant_id v2.id, grant_revision v2.counter, grant_epoch v2.counter, provision_command_id v2.id,
  provision_command_digest v2.digest, native_subject_digest v2.digest
);

CREATE FUNCTION v2.brain_inventory_text(value text) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog,v2,pg_temp AS $$
  SELECT int4send(octet_length(bytes)) || bytes FROM convert_to(value,'UTF8') AS bytes
$$;
REVOKE ALL ON FUNCTION v2.brain_inventory_text(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_inventory_text(text) TO v2_brain_inventory_definer;

CREATE FUNCTION v2.brain_inventory_row_bytes(r v2.brain_inventory_row) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog,v2,pg_temp AS $$
  SELECT v2.brain_inventory_text(r.environment_id) || v2.brain_inventory_text(r.caller_scope_id)
    || v2.brain_inventory_text(r.brain_scope_id) || v2.brain_inventory_text(r.brain_id) || int8send(r.generation)
    || v2.brain_inventory_text(r.provider_instance) || uuid_send(r.dataset_id)
    || v2.brain_inventory_text(r.principal_id) || v2.brain_inventory_text(r.actor_id) || int8send(r.credential_epoch)
    || v2.brain_inventory_text(r.grant_id) || int8send(r.grant_revision) || int8send(r.grant_epoch)
    || v2.brain_inventory_text(r.provision_command_id) || decode(r.provision_command_digest,'hex')
    || decode(r.native_subject_digest,'hex')
$$;
REVOKE ALL ON FUNCTION v2.brain_inventory_row_bytes(v2.brain_inventory_row) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_inventory_row_bytes(v2.brain_inventory_row) TO v2_brain_inventory_definer;

CREATE FUNCTION v2.brain_inventory_bytes(environment v2.id, entries v2.brain_inventory_row[]) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog,v2,pg_temp AS $$
  SELECT convert_to('gogo.brain.first-issuance-inventory.v1','UTF8') || decode('00','hex')
    || v2.brain_inventory_text(environment) || int4send(cardinality(entries))
    || COALESCE((SELECT string_agg(v2.brain_inventory_row_bytes(entries[position]),''::bytea ORDER BY position)
      FROM generate_subscripts(entries,1) AS indexes(position)),''::bytea)
$$;
REVOKE ALL ON FUNCTION v2.brain_inventory_bytes(v2.id,v2.brain_inventory_row[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_inventory_bytes(v2.id,v2.brain_inventory_row[]) TO v2_brain_inventory_definer;

CREATE FUNCTION v2.load_brain_first_inventory(
  entries v2.brain_inventory_row[], environment v2.id, pinned_digest v2.digest, expected_count bigint,
  signing_key v2.digest, detached_signature bytea, expected_incarnation v2.counter,
  expected_sequence v2.counter, expected_hash v2.digest, expected_challenge uuid
) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog,v2,pg_temp AS $$
DECLARE
  entry v2.brain_inventory_row;
  current_bytes bytea;
  previous_bytes bytea;
  held v2.recovery_gate%ROWTYPE;
  receipt v2.brain_inventory_receipts%ROWTYPE;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' OR NOT EXISTS (
    SELECT 1 FROM pg_roles login WHERE login.rolname = session_user
      AND login.rolcanlogin AND NOT login.rolsuper AND NOT login.rolbypassrls AND NOT login.rolcreaterole
      AND NOT login.rolcreatedb AND NOT login.rolreplication
      AND pg_has_role(login.oid,'v2_brain_inventory_verifier','MEMBER')
      AND NOT EXISTS (SELECT 1 FROM pg_roles other WHERE other.oid <> login.oid
        AND other.rolname <> 'v2_brain_inventory_verifier' AND pg_has_role(login.oid,other.oid,'MEMBER'))
  ) OR v2.lock_brain_inventory_gate() IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_inventory_verifier_required' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO STRICT held FROM v2.recovery_gate WHERE singleton;
  IF (held.registry_incarnation = expected_incarnation AND held.watermark = expected_sequence
      AND held.head = expected_hash AND held.brain_inventory_challenge = expected_challenge
      AND EXISTS (SELECT 1 FROM v2.deployment d WHERE d.environment_id = environment)
      AND cardinality(entries) = expected_count AND COALESCE(array_ndims(entries),1) = 1
      AND octet_length(detached_signature) = 64 AND signing_key IS NOT NULL
      AND encode(sha256(v2.brain_inventory_bytes(environment,entries)),'hex') = pinned_digest) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_inventory_proof_mismatch' USING ERRCODE = '23514';
  END IF;
  FOREACH entry IN ARRAY entries LOOP
    current_bytes := v2.brain_inventory_row_bytes(entry);
    IF current_bytes IS NULL OR entry.environment_id IS DISTINCT FROM environment
      OR (previous_bytes IS NOT NULL AND current_bytes <= previous_bytes)
      OR entry.caller_scope_id !~ '^organization[|][A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}[|][A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}[|][A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
      OR entry.brain_scope_id !~ '^organization[|][A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}[|]([|]|[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}[|]([A-Za-z0-9][A-Za-z0-9_.:/-]{0,127})?)$' THEN
      RAISE EXCEPTION 'brain_inventory_row_invalid' USING ERRCODE = '23514';
    END IF;
    previous_bytes := current_bytes;
  END LOOP;

  IF EXISTS (SELECT 1 FROM v2.brain_inventory_receipts r
    WHERE (r.environment_id,r.inventory_digest,r.row_count) IS DISTINCT FROM (environment,pinned_digest,expected_count)) THEN
    RAISE EXCEPTION 'brain_inventory_pin_changed' USING ERRCODE = '23514';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.brain_inventory_receipts) AND NOT EXISTS (SELECT 1 FROM v2.brain_first_issuance_inventory) THEN
    INSERT INTO v2.brain_first_issuance_inventory SELECT pinned_digest, item.* FROM unnest(entries) AS item;
  END IF;
  -- Count preserves multiplicity. EXCEPT both ways compares every typed field, including the pin.
  IF (SELECT count(*) FROM v2.brain_first_issuance_inventory) <> expected_count OR EXISTS (
    (SELECT * FROM v2.brain_first_issuance_inventory EXCEPT SELECT pinned_digest, item.* FROM unnest(entries) AS item)
    UNION ALL
    (SELECT pinned_digest, item.* FROM unnest(entries) AS item EXCEPT SELECT * FROM v2.brain_first_issuance_inventory)
  ) THEN
    RAISE EXCEPTION 'brain_inventory_projection_mismatch' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO receipt FROM v2.brain_inventory_receipts r WHERE
    (r.challenge,r.environment_id,r.inventory_digest,r.key_id) = (expected_challenge,environment,pinned_digest,signing_key);
  IF FOUND THEN
    IF (receipt.signature,receipt.verifier_login,receipt.incarnation,receipt.journal_sequence,receipt.journal_hash)
        IS DISTINCT FROM (detached_signature,session_user,expected_incarnation,expected_sequence,expected_hash) THEN
      RAISE EXCEPTION 'brain_inventory_receipt_conflict' USING ERRCODE = '23514';
    END IF;
    RETURN receipt.proof_id;
  END IF;
  INSERT INTO v2.brain_inventory_receipts
    (environment_id,inventory_digest,row_count,key_id,signature,verifier_login,incarnation,journal_sequence,journal_hash,challenge)
  VALUES (environment,pinned_digest,expected_count,signing_key,detached_signature,session_user,
    expected_incarnation,expected_sequence,expected_hash,expected_challenge)
  RETURNING * INTO receipt;
  RETURN receipt.proof_id;
END
$$;
ALTER FUNCTION v2.load_brain_first_inventory(v2.brain_inventory_row[],v2.id,v2.digest,bigint,v2.digest,bytea,
  v2.counter,v2.counter,v2.digest,uuid) OWNER TO v2_brain_inventory_definer;
REVOKE ALL ON FUNCTION v2.load_brain_first_inventory(v2.brain_inventory_row[],v2.id,v2.digest,bigint,v2.digest,bytea,
  v2.counter,v2.counter,v2.digest,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.load_brain_first_inventory(v2.brain_inventory_row[],v2.id,v2.digest,bigint,v2.digest,bytea,
  v2.counter,v2.counter,v2.digest,uuid) TO v2_brain_inventory_verifier;
REVOKE CREATE ON SCHEMA v2 FROM v2_brain_inventory_definer;

CREATE OR REPLACE FUNCTION v2.begin_registry_restore() RETURNS bigint
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog,v2,pg_temp AS $$
  UPDATE v2.recovery_gate SET is_open=false,restore_required=true,
    registry_incarnation=registry_incarnation + CASE WHEN restore_required THEN 0 ELSE 1 END,
    brain_inventory_challenge=NULL,brain_inventory_proof_id=NULL,
    brain_inventory_stage_xid=NULL,brain_inventory_confirmation_digest=NULL
  WHERE singleton RETURNING registry_incarnation
$$;

CREATE FUNCTION v2.begin_brain_inventory_restore() RETURNS TABLE(incarnation bigint,challenge uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog,v2,pg_temp AS $$
BEGIN
  incarnation := v2.begin_registry_restore();
  challenge := gen_random_uuid();
  UPDATE v2.recovery_gate SET brain_inventory_challenge=challenge WHERE singleton;
  IF FOUND THEN RETURN NEXT; END IF;
END
$$;
REVOKE ALL ON FUNCTION v2.begin_brain_inventory_restore() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.begin_brain_inventory_restore() TO v2_recovery;

CREATE OR REPLACE FUNCTION v2.complete_registry_restore(
  expected_watermark bigint, expected_head text, expected_incarnation bigint
) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog,v2,pg_temp AS $$ SELECT false $$;
REVOKE EXECUTE ON FUNCTION v2.complete_registry_restore(bigint,text,bigint) FROM v2_recovery;

CREATE FUNCTION v2.guard_brain_inventory_restore() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog,v2,pg_temp AS $$
BEGIN
  IF OLD.restore_required AND (NEW.is_open OR NOT NEW.restore_required) THEN
    IF current_user <> 'v2_owner' THEN
      RAISE EXCEPTION 'brain_inventory_restore_proof_required' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM v2.brain_inventory_receipts r
      WHERE (r.proof_id,r.challenge,r.incarnation,r.journal_sequence,r.journal_hash) =
        (NEW.brain_inventory_proof_id,OLD.brain_inventory_challenge,NEW.registry_incarnation,NEW.watermark,NEW.head)) THEN
      RAISE EXCEPTION 'brain_inventory_restore_proof_required' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION v2.guard_brain_inventory_restore() FROM PUBLIC;
CREATE TRIGGER guard_brain_inventory_restore BEFORE UPDATE ON v2.recovery_gate
  FOR EACH ROW EXECUTE FUNCTION v2.guard_brain_inventory_restore();

-- Stage the checked receipt while closed. Only an explicit post-ACK confirmation may open the gate.
CREATE FUNCTION v2.complete_brain_inventory_restore(
  expected_proof uuid, environment v2.id, pinned_digest v2.digest, signing_key v2.digest,
  expected_count bigint, expected_incarnation v2.counter, expected_sequence v2.counter,
  expected_hash v2.digest, expected_challenge uuid, confirmed boolean, confirmation_key uuid
) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog,v2,pg_temp AS $$
  WITH completed AS (
    UPDATE v2.recovery_gate g SET is_open=confirmed,restore_required=NOT confirmed,brain_inventory_proof_id=r.proof_id,
      brain_inventory_stage_xid=CASE WHEN confirmed THEN g.brain_inventory_stage_xid ELSE pg_current_xact_id() END,
      brain_inventory_confirmation_digest=encode(sha256(uuid_send(confirmation_key)),'hex')
    FROM v2.brain_inventory_receipts r
    WHERE g.singleton AND g.pending IS NULL AND confirmed IS NOT NULL AND confirmation_key IS NOT NULL
      AND ((NOT g.is_open AND g.restore_required) OR (confirmed AND g.is_open AND NOT g.restore_required))
      AND ((NOT confirmed AND g.brain_inventory_proof_id IS NULL)
        OR (confirmed AND g.brain_inventory_proof_id = expected_proof AND g.brain_inventory_stage_xid <> pg_current_xact_id()
            AND g.brain_inventory_confirmation_digest = encode(sha256(uuid_send(confirmation_key)),'hex')))
      AND (g.registry_incarnation,g.watermark,g.head,g.brain_inventory_challenge) =
        (expected_incarnation,expected_sequence,expected_hash,expected_challenge)
      AND (r.proof_id,r.environment_id,r.inventory_digest,r.key_id,r.row_count,r.incarnation,
          r.journal_sequence,r.journal_hash,r.challenge) =
        (expected_proof,environment,pinned_digest,signing_key,expected_count,expected_incarnation,
          expected_sequence,expected_hash,expected_challenge)
      AND EXISTS (SELECT 1 FROM v2.deployment d WHERE d.environment_id = environment)
      AND (SELECT count(*) FROM v2.brain_first_issuance_inventory) = expected_count
      AND NOT EXISTS (SELECT 1 FROM v2.brain_first_issuance_inventory i
        WHERE (i.environment_id,i.inventory_digest) IS DISTINCT FROM (environment,pinned_digest))
      AND encode(sha256(v2.brain_inventory_bytes(environment, ARRAY(
        SELECT typed.entry FROM v2.brain_first_issuance_inventory i
        CROSS JOIN LATERAL (SELECT ROW(i.environment_id,i.caller_scope_id,i.brain_scope_id,i.brain_id,i.generation,
          i.provider_instance,i.dataset_id,i.principal_id,i.actor_id,i.credential_epoch,i.grant_id,i.grant_revision,
          i.grant_epoch,i.provision_command_id,i.provision_command_digest,i.native_subject_digest)::v2.brain_inventory_row AS entry) typed
        ORDER BY v2.brain_inventory_row_bytes(typed.entry)
      ))),'hex') = pinned_digest
    RETURNING true
  )
  SELECT EXISTS (SELECT 1 FROM completed)
$$;
REVOKE ALL ON FUNCTION v2.complete_brain_inventory_restore(uuid,v2.id,v2.digest,v2.digest,bigint,v2.counter,v2.counter,v2.digest,uuid,boolean,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.complete_brain_inventory_restore(uuid,v2.id,v2.digest,v2.digest,bigint,v2.counter,v2.counter,v2.digest,uuid,boolean,uuid)
  TO v2_recovery;

CREATE FUNCTION v2.brain_native_subject_digest_v1(subject uuid) RETURNS v2.digest
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT encode(sha256(convert_to('gogo.brain.native-subject.v1','UTF8') || decode('00','hex')
    || uuid_send(subject)), 'hex')::v2.digest
$$;
REVOKE ALL ON FUNCTION v2.brain_native_subject_digest_v1(uuid) FROM PUBLIC;

CREATE TABLE v2.brain_read_tickets (
  ticket_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ticket_digest v2.digest NOT NULL UNIQUE,
  policy_decision_id v2.digest NOT NULL UNIQUE REFERENCES v2.brain_read_receipt_bindings(decision_id),
  invocation_digest_v1 v2.digest NOT NULL,
  registry_incarnation v2.counter NOT NULL CHECK (registry_incarnation > 0),
  inventory_digest v2.digest NOT NULL,
  environment_id v2.id NOT NULL,
  caller_scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  workflow_id text NOT NULL CHECK (char_length(workflow_id) BETWEEN 1 AND 256),
  run_id text NOT NULL CHECK (char_length(run_id) BETWEEN 1 AND 256),
  activity_id text NOT NULL CHECK (char_length(activity_id) BETWEEN 1 AND 256),
  attempt integer NOT NULL CHECK (attempt > 0),
  participant_id v2.id NOT NULL,
  delivery_attempt_id v2.id NOT NULL,
  brain_scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  scope_epoch v2.counter NOT NULL,
  policy_digest v2.digest NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  role text NOT NULL CHECK (role IN ('specialist','external_agent','service')),
  worker_login name NOT NULL,
  workload_id v2.id NOT NULL,
  correlation_id v2.id NOT NULL,
  generation v2.counter NOT NULL,
  grant_id v2.id NOT NULL,
  grant_revision v2.counter NOT NULL,
  grant_epoch v2.counter NOT NULL,
  credential_epoch v2.counter NOT NULL,
  cognee_user_id uuid NOT NULL,
  provider_instance v2.id NOT NULL,
  endpoint_id v2.id NOT NULL,
  dataset_id uuid NOT NULL,
  manifest_digest v2.digest NOT NULL,
  query_digest v2.digest NOT NULL,
  search_mode text NOT NULL CHECK (search_mode IN ('CHUNKS','CHUNKS_LEXICAL')),
  top_k integer NOT NULL CHECK (top_k BETWEEN 1 AND 64),
  call_deadline timestamptz NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL CHECK (expires_at > issued_at AND expires_at <= call_deadline
    AND expires_at <= issued_at + interval '5 minutes'),
  UNIQUE (registry_incarnation, environment_id, caller_scope_id, goal_id, workflow_id, run_id,
    activity_id, attempt, participant_id, brain_scope_id, brain_id),
  FOREIGN KEY (caller_scope_id,principal_id,actor_id) REFERENCES v2.memberships(scope_id,principal_id,actor_id),
  FOREIGN KEY (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,dataset_id)
    REFERENCES v2.brain_route_generations(environment_id,caller_scope_id,brain_scope_id,brain_id,generation,dataset_id),
  FOREIGN KEY (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,credential_epoch)
    REFERENCES v2.brain_principal_credentials(environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,credential_epoch)
);
ALTER TABLE v2.brain_read_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_read_tickets FORCE ROW LEVEL SECURITY;

CREATE TABLE v2.brain_ticket_consumptions (
  consume_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ticket_id uuid NOT NULL UNIQUE REFERENCES v2.brain_read_tickets(ticket_id),
  consumed_at timestamptz NOT NULL
);
ALTER TABLE v2.brain_ticket_consumptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_ticket_consumptions FORCE ROW LEVEL SECURITY;

CREATE TABLE v2.brain_jwt_issuances (
  issuance_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  consume_id uuid NOT NULL UNIQUE REFERENCES v2.brain_ticket_consumptions(consume_id),
  handle_digest v2.digest NOT NULL UNIQUE,
  jwt_fingerprint v2.digest NOT NULL,
  verified_subject uuid NOT NULL,
  jwt_exp timestamptz NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL CHECK (expires_at > issued_at AND expires_at <= jwt_exp
    AND jwt_exp <= issued_at + interval '60 seconds')
);
ALTER TABLE v2.brain_jwt_issuances ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_jwt_issuances FORCE ROW LEVEL SECURITY;

CREATE TABLE v2.brain_forward_claims (
  claim_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  issuance_id uuid NOT NULL UNIQUE REFERENCES v2.brain_jwt_issuances(issuance_id),
  dispatch_nonce_digest v2.digest NOT NULL UNIQUE,
  dispatch_xid xid8 NOT NULL UNIQUE,
  request_id v2.id NOT NULL,
  method text NOT NULL CHECK (method = 'POST'),
  request_path text NOT NULL CHECK (request_path = '/api/v1/search'),
  request_binding_digest v2.digest NOT NULL,
  claimed_at timestamptz NOT NULL
);
ALTER TABLE v2.brain_forward_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_forward_claims FORCE ROW LEVEL SECURITY;

GRANT USAGE, CREATE ON SCHEMA v2 TO v2_brain_issuance_definer;
GRANT USAGE ON SCHEMA v2 TO v2_brain_broker, v2_brain_ingress;
GRANT EXECUTE ON FUNCTION v2.setting(text), v2.binding(text), v2.selected_scope(),
  v2.lock_open_gate(text,text), v2.brain_registry_canonical_json(jsonb),
  v2.lock_brain_read_turn(text,v2.id,text,text,text,integer,v2.id),
  v2.brain_invocation_digest_v1(v2.brain_read_invocation), v2.brain_invocation_bytes_v1(v2.brain_read_invocation),
  v2.brain_native_subject_digest_v1(uuid),
  v2.brain_registry_target_cohort_authorized(text,text,text,text,bigint,text,text,text,bigint,bigint,timestamptz)
  TO v2_brain_issuance_definer;

-- Service identity is checked against the authenticated login, including transitive membership.
CREATE TABLE v2.brain_read_service_logins (
  login_name name PRIMARY KEY,
  environment_id v2.id NOT NULL,
  entry_role name NOT NULL CHECK (entry_role IN ('v2_brain_broker','v2_brain_ingress'))
);
ALTER TABLE v2.brain_read_service_logins ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_read_service_logins FORCE ROW LEVEL SECURITY;
CREATE POLICY brain_read_service_self ON v2.brain_read_service_logins FOR SELECT TO v2_brain_issuance_definer
  USING (login_name = session_user);
CREATE POLICY brain_read_service_manage ON v2.brain_read_service_logins TO v2_owner USING (true) WITH CHECK (true);
GRANT SELECT (login_name, environment_id, entry_role) ON v2.brain_read_service_logins TO v2_brain_issuance_definer;
GRANT SELECT (login_name, environment_id, workload_id) ON v2.brain_read_worker_logins TO v2_brain_issuance_definer;
CREATE POLICY brain_read_worker_issuance ON v2.brain_read_worker_logins FOR SELECT TO v2_brain_issuance_definer
  USING (login_name = session_user OR EXISTS (SELECT 1 FROM v2.brain_read_service_logins s
    WHERE s.environment_id = brain_read_worker_logins.environment_id));
GRANT SELECT (singleton,is_open,pending,restore_required,registry_incarnation,watermark,head,
  brain_inventory_proof_id,brain_issuance_proof_id)
  ON v2.recovery_gate TO v2_brain_issuance_definer;

CREATE FUNCTION v2.brain_issuance_service_environment(expected_role name) RETURNS v2.id
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT service.environment_id FROM v2.brain_read_service_logins service
  JOIN pg_catalog.pg_roles login ON login.rolname = service.login_name
  WHERE service.login_name = session_user AND service.entry_role = expected_role
    AND login.rolcanlogin AND NOT login.rolsuper AND NOT login.rolbypassrls AND NOT login.rolcreaterole
    AND NOT login.rolcreatedb AND NOT login.rolreplication
    AND pg_has_role(login.oid,service.entry_role,'MEMBER')
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles other WHERE other.oid <> login.oid
      AND other.rolname <> service.entry_role AND pg_has_role(login.oid,other.oid,'MEMBER'))
$$;
ALTER FUNCTION v2.brain_issuance_service_environment(name) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_issuance_service_environment(name) FROM PUBLIC;

CREATE FUNCTION v2.brain_issuance_environment() RETURNS v2.id
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE(v2.brain_issuance_service_environment('v2_brain_broker'),
    v2.brain_issuance_service_environment('v2_brain_ingress'),
    (SELECT wrk.environment_id FROM v2.brain_read_worker_logins wrk WHERE wrk.login_name = session_user))
$$;
ALTER FUNCTION v2.brain_issuance_environment() OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_issuance_environment() FROM PUBLIC;

CREATE POLICY brain_read_decision_issuance ON v2.policy_decisions FOR SELECT TO v2_brain_issuance_definer
  USING (brain_read_xid = pg_current_xact_id_if_assigned() AND scope_id = v2.selected_scope()
    AND principal_id = v2.setting('principal') AND environment_id = v2.brain_issuance_environment());
GRANT SELECT (decision_id,scope_id,actor_id,principal_id,role,session_id,channel,environment_id,operation,outcome,
  policy_digest,request_digest,target_digest,grant_id,grant_revision,grant_epoch,deny_watermark,correlation_id,
  binding_kind,brain_read_xid) ON v2.policy_decisions TO v2_brain_issuance_definer;
CREATE POLICY brain_read_receipt_binding_lookup ON v2.brain_read_receipt_bindings
  FOR SELECT TO v2_brain_issuance_definer
  USING (EXISTS (SELECT 1 FROM v2.policy_decisions d WHERE d.decision_id = brain_read_receipt_bindings.decision_id));
GRANT SELECT (decision_id,invocation_digest_v1) ON v2.brain_read_receipt_bindings TO v2_brain_issuance_definer;

CREATE POLICY brain_first_issuance_inventory_read ON v2.brain_first_issuance_inventory
  FOR SELECT TO v2_brain_issuance_definer USING (environment_id = v2.brain_issuance_environment());
GRANT SELECT ON v2.brain_first_issuance_inventory TO v2_brain_issuance_definer;

CREATE POLICY brain_read_route_lookup ON v2.brain_route_generations FOR SELECT TO v2_brain_issuance_definer
  USING (environment_id = v2.brain_issuance_environment());
GRANT SELECT (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance,
  endpoint_id,dataset_id,manifest_digest,search_modes,max_results,attestation_expires_at,status)
  ON v2.brain_route_generations TO v2_brain_issuance_definer;
CREATE POLICY brain_read_credential_lookup ON v2.brain_principal_credentials FOR SELECT TO v2_brain_issuance_definer
  USING (environment_id = v2.brain_issuance_environment());
GRANT SELECT (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance,principal_id,actor_id,
  credential_epoch,grant_id,grant_revision,grant_epoch,cognee_user_id,credential_ref,status,effective_at,
  provision_command_id,provision_command_digest) ON v2.brain_principal_credentials TO v2_brain_issuance_definer;

CREATE POLICY brain_read_deployment_lookup ON v2.deployment FOR SELECT TO v2_brain_issuance_definer
  USING (environment_id = v2.brain_issuance_environment());
GRANT SELECT (environment_id,policy_digest) ON v2.deployment TO v2_brain_issuance_definer;
CREATE POLICY brain_read_member_lookup ON v2.memberships FOR SELECT TO v2_brain_issuance_definer USING (true);
GRANT SELECT (scope_id,principal_id,actor_id,role,active,epoch,purposes,privileges) ON v2.memberships TO v2_brain_issuance_definer;
CREATE POLICY brain_read_identity_lookup ON v2.identity_bindings FOR SELECT TO v2_brain_issuance_definer
  USING (channel = 'worker');
GRANT SELECT (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
  ON v2.identity_bindings TO v2_brain_issuance_definer;
CREATE POLICY brain_read_settled_lookup ON v2.brain_turn_records FOR SELECT TO v2_brain_issuance_definer USING (true);
GRANT SELECT (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id)
  ON v2.brain_turn_records TO v2_brain_issuance_definer;
CREATE POLICY brain_read_denial_lookup ON v2.brain_registry_denials FOR SELECT TO v2_brain_issuance_definer
  USING (environment_id = v2.brain_issuance_environment());
GRANT SELECT (kind,environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,denial)
  ON v2.brain_registry_denials TO v2_brain_issuance_definer;
CREATE POLICY brain_read_debt_lookup ON v2.brain_registry_native_revocations FOR SELECT TO v2_brain_issuance_definer
  USING (environment_id = v2.brain_issuance_environment());
GRANT SELECT (environment_id,caller_scope_id,brain_scope_id,brain_id,principal_id)
  ON v2.brain_registry_native_revocations TO v2_brain_issuance_definer;

CREATE TYPE v2.brain_read_head AS (watermark v2.counter, head_hash v2.digest, inventory_digest v2.digest);
CREATE TYPE v2.brain_read_expectation AS (
  registry_incarnation v2.counter, generation v2.counter, credential_epoch v2.counter, dataset_id uuid, manifest_digest v2.digest,
  endpoint_id v2.id, query_digest v2.digest, search_mode text, top_k integer,
  head v2.brain_read_head
);
CREATE TYPE v2.brain_forward_request AS (
  head v2.brain_read_head, request_id v2.id, invocation_digest v2.digest, correlation_id v2.id,
  jwt_fingerprint v2.digest, origin text, method text, path text, dataset_id uuid,
  query_digest v2.digest, search_mode text, top_k integer, deadline timestamptz
);

CREATE POLICY brain_inventory_receipt_serving ON v2.brain_inventory_receipts
  FOR SELECT TO v2_brain_issuance_definer USING (environment_id = v2.brain_issuance_environment());
GRANT SELECT (proof_id,environment_id,incarnation,inventory_digest,row_count)
  ON v2.brain_inventory_receipts TO v2_brain_issuance_definer;

CREATE FUNCTION v2.brain_issuance_lock_gate(proof v2.brain_read_head) RETURNS bigint
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed'
    OR proof.inventory_digest IS NULL
    OR v2.lock_open_gate(proof.watermark::text,proof.head_hash) IS NOT TRUE THEN RETURN NULL; END IF;
  RETURN (SELECT g.registry_incarnation FROM v2.recovery_gate g JOIN v2.brain_inventory_receipts r
    ON r.proof_id = g.brain_inventory_proof_id AND r.incarnation = g.registry_incarnation
    JOIN v2.deployment d ON d.environment_id = r.environment_id
    WHERE g.singleton AND g.is_open AND g.pending IS NULL AND NOT g.restore_required AND g.brain_issuance_proof_id = r.proof_id
      AND g.watermark = proof.watermark AND g.head = proof.head_hash
      AND r.inventory_digest = proof.inventory_digest AND r.row_count > 0);
END
$$;
ALTER FUNCTION v2.brain_issuance_lock_gate(v2.brain_read_head) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_issuance_lock_gate(v2.brain_read_head) FROM PUBLIC;

CREATE FUNCTION v2.brain_issuance_lock_keys(i v2.brain_read_invocation, principal v2.id) RETURNS void
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',i.environment_id,i.caller_scope_id,i.brain_scope_id,i.brain_id),0));
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',i.environment_id,i.caller_scope_id,i.brain_scope_id,i.brain_id,principal),0));
  PERFORM v2.lock_brain_read_turn(i.caller_scope_id,i.goal_id,i.workflow_id,i.run_id,i.activity_id,i.attempt,i.participant_id);
END
$$;
ALTER FUNCTION v2.brain_issuance_lock_keys(v2.brain_read_invocation,v2.id) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_issuance_lock_keys(v2.brain_read_invocation,v2.id) FROM PUBLIC;

CREATE FUNCTION v2.brain_ticket_invocation(t v2.brain_read_tickets) RETURNS v2.brain_read_invocation
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT ROW(t.environment_id,t.caller_scope_id,t.goal_id,t.workflow_id,t.run_id,t.activity_id,t.attempt,
    t.participant_id,t.delivery_attempt_id,t.brain_scope_id,t.brain_id)::v2.brain_read_invocation
$$;
ALTER FUNCTION v2.brain_ticket_invocation(v2.brain_read_tickets) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_ticket_invocation(v2.brain_read_tickets) FROM PUBLIC;

GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.brain_issuance_grant_expiry(scope text, grant_key text, revision_key bigint, epoch_key bigint)
RETURNS timestamptz
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT g.expires_at FROM v2.grants g
  WHERE (g.scope_id,g.grant_id,g.revision,g.revoke_epoch) = (scope,grant_key,revision_key,epoch_key)
$$;
ALTER FUNCTION v2.brain_issuance_grant_expiry(text,text,bigint,bigint) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_issuance_grant_expiry(text,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_issuance_grant_expiry(text,text,bigint,bigint) TO v2_brain_issuance_definer;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;

-- Returns the reference only inside the definer boundary. The consume winner is its only external reader.
CREATE FUNCTION v2.brain_issuance_live(t v2.brain_read_tickets, checked_at timestamptz) RETURNS v2.id
LANGUAGE sql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT c.credential_ref
  FROM v2.brain_principal_credentials c
  JOIN v2.brain_route_generations r USING (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance)
  JOIN v2.brain_first_issuance_inventory inventory USING (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,
    provider_instance,dataset_id,principal_id,actor_id,credential_epoch,grant_id,grant_revision,grant_epoch,
    provision_command_id,provision_command_digest)
  WHERE (c.environment_id,c.caller_scope_id,c.brain_scope_id,c.brain_id,c.generation,c.credential_epoch,c.principal_id,c.actor_id,
      c.provider_instance,c.cognee_user_id,c.grant_id,c.grant_revision,c.grant_epoch,r.endpoint_id,r.dataset_id,r.manifest_digest) =
    (t.environment_id,t.caller_scope_id,t.brain_scope_id,t.brain_id,t.generation,t.credential_epoch,t.principal_id,t.actor_id,
      t.provider_instance,t.cognee_user_id,t.grant_id,t.grant_revision,t.grant_epoch,t.endpoint_id,t.dataset_id,t.manifest_digest)
    AND c.status = 'active' AND c.effective_at <= checked_at AND r.status = 'active'
    AND t.expires_at > checked_at AND r.attestation_expires_at >= t.expires_at
    AND t.search_mode = ANY(r.search_modes) AND t.top_k <= r.max_results
    AND inventory.inventory_digest = t.inventory_digest
    AND inventory.native_subject_digest = v2.brain_native_subject_digest_v1(c.cognee_user_id)
    AND EXISTS (SELECT 1 FROM v2.deployment d WHERE (d.environment_id,d.policy_digest) = (t.environment_id,t.policy_digest))
    AND EXISTS (SELECT 1 FROM v2.recovery_gate g WHERE g.singleton AND g.is_open AND g.pending IS NULL
      AND NOT g.restore_required AND g.registry_incarnation = t.registry_incarnation)
    AND EXISTS (SELECT 1 FROM v2.brain_read_worker_logins worker JOIN pg_catalog.pg_roles login ON login.rolname = worker.login_name
      WHERE (worker.login_name,worker.environment_id,worker.workload_id) = (t.worker_login,t.environment_id,t.workload_id)
      AND login.rolcanlogin AND NOT login.rolsuper AND NOT login.rolbypassrls AND NOT login.rolcreaterole
      AND NOT login.rolcreatedb AND NOT login.rolreplication AND pg_has_role(login.oid,'v2_app','MEMBER')
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles other WHERE other.oid <> login.oid
        AND other.rolname <> 'v2_app' AND pg_has_role(login.oid,other.oid,'MEMBER')))
    AND EXISTS (SELECT 1 FROM v2.memberships m JOIN v2.identity_bindings b USING (scope_id,principal_id,actor_id,epoch)
      WHERE (m.scope_id,m.principal_id,m.actor_id,m.role,m.epoch) = (t.caller_scope_id,t.principal_id,t.actor_id,t.role,t.scope_epoch)
      AND m.active AND b.active AND b.channel = 'worker' AND 'reason' = ANY(m.purposes) AND 'read' = ANY(m.privileges)
      AND b.external_digest = encode(sha256(convert_to('worker:' || t.environment_id || ':' || t.principal_id,'UTF8')),'hex'))
    AND v2.brain_registry_target_cohort_authorized(t.environment_id,t.caller_scope_id,t.brain_scope_id,t.brain_id,
      t.generation,t.principal_id,t.actor_id,t.grant_id,t.grant_revision,t.grant_epoch,checked_at)
    AND NOT EXISTS (SELECT 1 FROM v2.brain_turn_records turn
      WHERE (turn.scope_id,turn.goal_id,turn.workflow_id,turn.run_id,turn.activity_id,turn.attempt,turn.participant_id) =
        (t.caller_scope_id,t.goal_id,t.workflow_id,t.run_id,t.activity_id,t.attempt,t.participant_id))
    AND NOT EXISTS (SELECT 1 FROM v2.brain_registry_denials denied
      WHERE (denied.environment_id,denied.caller_scope_id,denied.brain_scope_id,denied.brain_id) =
        (t.environment_id,t.caller_scope_id,t.brain_scope_id,t.brain_id)
      AND (denied.principal_id = t.principal_id OR (denied.kind = 'revoke_brain_route_generation'
        AND (denied.generation = t.generation OR EXISTS (
          SELECT 1 FROM jsonb_array_elements(denied.denial->'affectedCredentials') item
          WHERE item->>'principalId' = t.principal_id)))))
    AND NOT EXISTS (SELECT 1 FROM v2.brain_registry_native_revocations debt
      WHERE (debt.environment_id,debt.caller_scope_id,debt.brain_scope_id,debt.brain_id,debt.principal_id) =
        (t.environment_id,t.caller_scope_id,t.brain_scope_id,t.brain_id,t.principal_id))
$$;
ALTER FUNCTION v2.brain_issuance_live(v2.brain_read_tickets,timestamptz) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_issuance_live(v2.brain_read_tickets,timestamptz) FROM PUBLIC;

CREATE POLICY brain_read_ticket_lookup ON v2.brain_read_tickets
  FOR SELECT TO v2_brain_issuance_definer USING (environment_id = v2.brain_issuance_environment()
    AND ((worker_login = session_user AND caller_scope_id = v2.selected_scope()
      AND principal_id = v2.setting('principal') AND actor_id = v2.setting('actor')) OR EXISTS (SELECT 1 FROM v2.brain_read_service_logins s
      WHERE s.environment_id = brain_read_tickets.environment_id)));
CREATE POLICY brain_read_ticket_append ON v2.brain_read_tickets
  FOR INSERT TO v2_brain_issuance_definer WITH CHECK (
    environment_id = v2.brain_issuance_environment() AND worker_login = session_user
    AND caller_scope_id = v2.selected_scope() AND v2.setting('purpose') = 'reason' AND v2.binding('read')
    AND EXISTS (SELECT 1 FROM v2.brain_read_receipt_bindings binding JOIN v2.policy_decisions d USING (decision_id)
      WHERE (binding.decision_id,binding.invocation_digest_v1,d.brain_read_xid,d.correlation_id,d.scope_id,
        d.principal_id,d.actor_id,d.environment_id) =
        (brain_read_tickets.policy_decision_id,brain_read_tickets.invocation_digest_v1,pg_current_xact_id(),
          brain_read_tickets.correlation_id,brain_read_tickets.caller_scope_id,brain_read_tickets.principal_id,
          brain_read_tickets.actor_id,brain_read_tickets.environment_id)
      AND d.operation = 'evidence.read' AND d.outcome = 'allow' AND d.binding_kind = 'read' AND d.channel = 'worker')
    AND v2.brain_issuance_live(brain_read_tickets,clock_timestamp()) IS NOT NULL);

CREATE POLICY brain_read_consume_lookup ON v2.brain_ticket_consumptions
  FOR SELECT TO v2_brain_issuance_definer USING (EXISTS (
    SELECT 1 FROM v2.brain_read_tickets t WHERE t.ticket_id = brain_ticket_consumptions.ticket_id));
CREATE POLICY brain_read_consume_append ON v2.brain_ticket_consumptions
  FOR INSERT TO v2_brain_issuance_definer WITH CHECK (EXISTS (
    SELECT 1 FROM v2.brain_read_tickets t WHERE t.ticket_id = brain_ticket_consumptions.ticket_id
      AND t.environment_id = v2.brain_issuance_service_environment('v2_brain_broker')
      AND v2.brain_issuance_live(t,clock_timestamp()) IS NOT NULL));
CREATE POLICY brain_read_jwt_lookup ON v2.brain_jwt_issuances
  FOR SELECT TO v2_brain_issuance_definer USING (EXISTS (
    SELECT 1 FROM v2.brain_ticket_consumptions c WHERE c.consume_id = brain_jwt_issuances.consume_id));
CREATE POLICY brain_read_jwt_append ON v2.brain_jwt_issuances
  FOR INSERT TO v2_brain_issuance_definer WITH CHECK (EXISTS (
    SELECT 1 FROM v2.brain_ticket_consumptions c JOIN v2.brain_read_tickets t USING (ticket_id)
    WHERE c.consume_id = brain_jwt_issuances.consume_id
      AND t.environment_id = v2.brain_issuance_service_environment('v2_brain_broker')
      AND t.cognee_user_id = brain_jwt_issuances.verified_subject
      AND brain_jwt_issuances.expires_at <= t.expires_at AND v2.brain_issuance_live(t,clock_timestamp()) IS NOT NULL));
CREATE POLICY brain_read_claim_lookup ON v2.brain_forward_claims
  FOR SELECT TO v2_brain_issuance_definer USING (EXISTS (
    SELECT 1 FROM v2.brain_jwt_issuances j WHERE j.issuance_id = brain_forward_claims.issuance_id));
CREATE POLICY brain_read_claim_append ON v2.brain_forward_claims
  FOR INSERT TO v2_brain_issuance_definer WITH CHECK (EXISTS (
    SELECT 1 FROM v2.brain_jwt_issuances j JOIN v2.brain_ticket_consumptions c USING (consume_id)
    JOIN v2.brain_read_tickets t USING (ticket_id)
    WHERE j.issuance_id = brain_forward_claims.issuance_id
      AND t.environment_id = v2.brain_issuance_service_environment('v2_brain_ingress')
      AND j.expires_at > clock_timestamp() AND v2.brain_issuance_live(t,clock_timestamp()) IS NOT NULL));
-- Every column on these private projections is needed by the typed parent proof or phase insert.
GRANT SELECT, INSERT ON v2.brain_read_tickets,v2.brain_ticket_consumptions,
  v2.brain_jwt_issuances,v2.brain_forward_claims TO v2_brain_issuance_definer;

CREATE FUNCTION v2.issue_brain_read_ticket(decision_id v2.digest, invocation v2.brain_read_invocation,
  expected_binding v2.brain_read_expectation, ticket_digest v2.digest, deadline timestamptz) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  t v2.brain_read_tickets%ROWTYPE;
  receipt record;
  mapping record;
  inv_digest v2.digest;
  granted_until timestamptz;
  turn_time timestamptz;
  ticket_key uuid;
  temporal jsonb;
  brain_scope jsonb;
  target jsonb;
  request jsonb;
BEGIN
  t.registry_incarnation := v2.brain_issuance_lock_gate(expected_binding.head);
  IF (t.registry_incarnation = expected_binding.registry_incarnation AND invocation.environment_id = v2.brain_issuance_environment()
      AND invocation.caller_scope_id = v2.selected_scope() AND v2.setting('channel') = 'worker'
      AND v2.setting('purpose') = 'reason' AND v2.setting('action') = 'read' AND v2.binding('read')
      AND (expected_binding.head).watermark::text = v2.setting('watermark')
      AND (expected_binding.head).head_hash = v2.setting('head')) IS NOT TRUE THEN RETURN NULL; END IF;
  inv_digest := v2.brain_invocation_digest_v1(invocation);
  IF inv_digest IS NULL THEN RETURN NULL; END IF;
  t.principal_id := v2.setting('principal');
  PERFORM v2.brain_issuance_lock_keys(invocation,t.principal_id);
  turn_time := clock_timestamp();
  SELECT d.scope_id,d.actor_id,d.principal_id,d.role,d.session_id,d.channel,d.environment_id,d.operation,d.outcome,
    d.policy_digest,d.request_digest,d.target_digest,d.grant_id,d.grant_revision,d.grant_epoch,d.deny_watermark,
    d.correlation_id,d.binding_kind,d.brain_read_xid,b.invocation_digest_v1
  INTO receipt FROM v2.policy_decisions d JOIN v2.brain_read_receipt_bindings b USING (decision_id)
  WHERE d.decision_id = issue_brain_read_ticket.decision_id;
  IF NOT FOUND OR (receipt.brain_read_xid = pg_current_xact_id() AND receipt.invocation_digest_v1 = inv_digest
      AND receipt.operation = 'evidence.read' AND receipt.outcome = 'allow' AND receipt.binding_kind = 'read'
      AND receipt.actor_id = v2.setting('actor') AND receipt.principal_id = t.principal_id
      AND receipt.role = v2.setting('role') AND receipt.session_id = v2.setting('session')
      AND receipt.channel = 'worker' AND receipt.scope_id = invocation.caller_scope_id
      AND receipt.environment_id = invocation.environment_id AND receipt.policy_digest = v2.setting('policy')
      AND receipt.deny_watermark = (expected_binding.head).watermark) IS NOT TRUE THEN RETURN NULL; END IF;

  temporal := jsonb_build_object('workflowId',invocation.workflow_id,'runId',invocation.run_id,
    'activityId',invocation.activity_id,'attempt',invocation.attempt);
  brain_scope := jsonb_strip_nulls(jsonb_build_object('version',1,'kind','organization',
    'organizationId',split_part(invocation.brain_scope_id,'|',2),
    'workspaceId',NULLIF(split_part(invocation.brain_scope_id,'|',3),''),
    'productId',NULLIF(split_part(invocation.brain_scope_id,'|',4),'')));
  target := jsonb_build_object('scope',brain_scope,'kind','brain','resourceId',invocation.brain_id);
  request := jsonb_build_object('version',1,'operation','evidence.read','resource',target,'purpose','reason',
    'correlationId',receipt.correlation_id,'grant',jsonb_build_object('grantId',receipt.grant_id,
      'revision',receipt.grant_revision,'revokeEpoch',receipt.grant_epoch),'approval',NULL,'expectedRevision',NULL);
  IF (receipt.session_id = encode(sha256(convert_to(v2.brain_registry_canonical_json(temporal),'UTF8')),'hex')
      AND receipt.correlation_id = encode(sha256(convert_to(v2.brain_registry_canonical_json(jsonb_build_object(
        'temporal',temporal,'participantId',invocation.participant_id,'brain',invocation.brain_id,
        'brainScope',brain_scope)),'UTF8')),'hex')
      AND receipt.request_digest = encode(sha256(convert_to(v2.brain_registry_canonical_json(request),'UTF8')),'hex')
      AND receipt.target_digest = encode(sha256(convert_to(v2.brain_registry_canonical_json(target),'UTF8')),'hex')
      AND (invocation.participant_id LIKE 'builder:%' OR invocation.participant_id ~ '^critic:[0-9a-f]{64}$')) IS NOT TRUE
  THEN RETURN NULL; END IF;

  SELECT r.endpoint_id,r.provider_instance,r.attestation_expires_at,c.cognee_user_id,worker.workload_id
  INTO mapping FROM v2.brain_route_generations r JOIN v2.brain_principal_credentials c
    USING (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance)
  JOIN v2.brain_read_worker_logins worker ON worker.environment_id = r.environment_id AND worker.login_name = session_user
  WHERE (r.environment_id,r.caller_scope_id,r.brain_scope_id,r.brain_id,r.generation,r.dataset_id,r.manifest_digest,
      r.endpoint_id,c.principal_id,c.actor_id,c.credential_epoch,c.grant_id,c.grant_revision,c.grant_epoch) =
    (invocation.environment_id,invocation.caller_scope_id,invocation.brain_scope_id,invocation.brain_id,
      expected_binding.generation,expected_binding.dataset_id,expected_binding.manifest_digest,expected_binding.endpoint_id,
      receipt.principal_id,receipt.actor_id,expected_binding.credential_epoch,receipt.grant_id,receipt.grant_revision,receipt.grant_epoch)
    AND r.status = 'active' AND c.status = 'active';
  IF NOT FOUND THEN RETURN NULL; END IF;
  granted_until := v2.brain_issuance_grant_expiry(invocation.brain_scope_id,receipt.grant_id,receipt.grant_revision,receipt.grant_epoch);
  IF granted_until IS NULL OR deadline IS NULL OR NOT isfinite(deadline) THEN RETURN NULL; END IF;
  t.ticket_id := gen_random_uuid();
  t.ticket_digest := issue_brain_read_ticket.ticket_digest;
  t.policy_decision_id := issue_brain_read_ticket.decision_id;
  t.invocation_digest_v1 := inv_digest;
  t.inventory_digest := (expected_binding.head).inventory_digest;
  t.environment_id := invocation.environment_id;
  t.caller_scope_id := invocation.caller_scope_id;
  t.goal_id := invocation.goal_id;
  t.workflow_id := invocation.workflow_id;
  t.run_id := invocation.run_id;
  t.activity_id := invocation.activity_id;
  t.attempt := invocation.attempt;
  t.participant_id := invocation.participant_id;
  t.delivery_attempt_id := invocation.delivery_attempt_id;
  t.brain_scope_id := invocation.brain_scope_id;
  t.brain_id := invocation.brain_id;
  t.scope_epoch := v2.setting('epoch')::bigint;
  t.policy_digest := receipt.policy_digest;
  t.actor_id := receipt.actor_id;
  t.role := receipt.role;
  t.worker_login := session_user;
  t.workload_id := mapping.workload_id;
  t.correlation_id := receipt.correlation_id;
  t.generation := expected_binding.generation;
  t.grant_id := receipt.grant_id;
  t.grant_revision := receipt.grant_revision;
  t.grant_epoch := receipt.grant_epoch;
  t.credential_epoch := expected_binding.credential_epoch;
  t.cognee_user_id := mapping.cognee_user_id;
  t.provider_instance := mapping.provider_instance;
  t.endpoint_id := mapping.endpoint_id;
  t.dataset_id := expected_binding.dataset_id;
  t.manifest_digest := expected_binding.manifest_digest;
  t.query_digest := expected_binding.query_digest;
  t.search_mode := expected_binding.search_mode;
  t.top_k := expected_binding.top_k;
  t.call_deadline := deadline;
  t.issued_at := turn_time;
  t.expires_at := least(deadline,granted_until,mapping.attestation_expires_at,turn_time + interval '5 minutes');
  IF v2.brain_issuance_live(t,clock_timestamp()) IS NULL THEN RETURN NULL; END IF;
  INSERT INTO v2.brain_read_tickets SELECT (t).* ON CONFLICT DO NOTHING RETURNING ticket_id INTO ticket_key;
  RETURN ticket_key;
END
$$;
ALTER FUNCTION v2.issue_brain_read_ticket(v2.digest,v2.brain_read_invocation,v2.brain_read_expectation,v2.digest,timestamptz)
  OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.issue_brain_read_ticket(v2.digest,v2.brain_read_invocation,v2.brain_read_expectation,v2.digest,timestamptz)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.issue_brain_read_ticket(v2.digest,v2.brain_read_invocation,v2.brain_read_expectation,v2.digest,timestamptz)
  TO v2_app;

-- BR001 reports expiry only after the phase's caller and binding checks. No material is returned.
CREATE FUNCTION v2.consume_brain_read_ticket(ticket_digest v2.digest, peer_workload v2.id, invocation_digest v2.digest,
  proof v2.brain_read_head)
RETURNS TABLE (consume_id uuid, credential_ref v2.id, cognee_user_id uuid, provider_instance v2.id,
  endpoint_id v2.id, dataset_id uuid, deadline timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  t v2.brain_read_tickets%ROWTYPE;
  incarnation bigint;
  environment v2.id := v2.brain_issuance_service_environment('v2_brain_broker');
  reference v2.id;
  key uuid;
BEGIN
  IF environment IS NULL THEN RETURN; END IF;
  incarnation := v2.brain_issuance_lock_gate(proof);
  IF incarnation IS NULL THEN RETURN; END IF;
  SELECT x.* INTO t FROM v2.brain_read_tickets x WHERE x.ticket_digest = consume_brain_read_ticket.ticket_digest;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM v2.brain_issuance_lock_keys(v2.brain_ticket_invocation(t),t.principal_id);
  SELECT x.* INTO t FROM v2.brain_read_tickets x WHERE x.ticket_digest = consume_brain_read_ticket.ticket_digest;
  IF NOT FOUND OR (t.registry_incarnation = incarnation AND t.inventory_digest = proof.inventory_digest
      AND t.environment_id = environment AND t.workload_id = peer_workload
      AND t.invocation_digest_v1 = invocation_digest) IS NOT TRUE THEN RETURN; END IF;
  IF t.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'brain_read_expired' USING ERRCODE = 'BR001';
  END IF;
  reference := v2.brain_issuance_live(t,clock_timestamp());
  IF reference IS NULL THEN RETURN; END IF;
  INSERT INTO v2.brain_ticket_consumptions AS c (ticket_id,consumed_at)
    VALUES (t.ticket_id,clock_timestamp()) ON CONFLICT DO NOTHING RETURNING c.consume_id INTO key;
  IF key IS NOT NULL THEN
    RETURN QUERY SELECT key,reference,t.cognee_user_id,t.provider_instance,t.endpoint_id,t.dataset_id,t.expires_at;
  END IF;
END
$$;
ALTER FUNCTION v2.consume_brain_read_ticket(v2.digest,v2.id,v2.digest,v2.brain_read_head) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.consume_brain_read_ticket(v2.digest,v2.id,v2.digest,v2.brain_read_head) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.consume_brain_read_ticket(v2.digest,v2.id,v2.digest,v2.brain_read_head) TO v2_brain_broker;

CREATE FUNCTION v2.commit_brain_jwt_issue(consume_id uuid, observed_subject uuid, jwt_fingerprint v2.digest,
  jwt_exp timestamptz, handle_digest v2.digest, proof v2.brain_read_head) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  t v2.brain_read_tickets%ROWTYPE;
  incarnation bigint;
  environment v2.id := v2.brain_issuance_service_environment('v2_brain_broker');
  checked_at timestamptz;
  key uuid;
BEGIN
  IF environment IS NULL THEN RETURN NULL; END IF;
  incarnation := v2.brain_issuance_lock_gate(proof);
  IF incarnation IS NULL THEN RETURN NULL; END IF;
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    WHERE c.consume_id = commit_brain_jwt_issue.consume_id;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM v2.brain_issuance_lock_keys(v2.brain_ticket_invocation(t),t.principal_id);
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    WHERE c.consume_id = commit_brain_jwt_issue.consume_id;
  checked_at := clock_timestamp();
  IF NOT FOUND OR (t.registry_incarnation = incarnation AND t.inventory_digest = proof.inventory_digest
      AND t.environment_id = environment AND observed_subject = t.cognee_user_id
      AND jwt_exp IS NOT NULL AND jwt_exp <= checked_at + interval '60 seconds') IS NOT TRUE THEN RETURN NULL; END IF;
  IF least(t.expires_at,jwt_exp) <= checked_at THEN
    RAISE EXCEPTION 'brain_read_expired' USING ERRCODE = 'BR001';
  END IF;
  IF v2.brain_issuance_live(t,checked_at) IS NULL THEN RETURN NULL; END IF;
  INSERT INTO v2.brain_jwt_issuances AS j
    (consume_id,handle_digest,jwt_fingerprint,verified_subject,jwt_exp,issued_at,expires_at)
  VALUES (commit_brain_jwt_issue.consume_id,commit_brain_jwt_issue.handle_digest,commit_brain_jwt_issue.jwt_fingerprint,
    observed_subject,commit_brain_jwt_issue.jwt_exp,checked_at,least(commit_brain_jwt_issue.jwt_exp,t.expires_at))
  ON CONFLICT DO NOTHING RETURNING j.issuance_id INTO key;
  RETURN key;
END
$$;
ALTER FUNCTION v2.commit_brain_jwt_issue(uuid,uuid,v2.digest,timestamptz,v2.digest,v2.brain_read_head)
  OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.commit_brain_jwt_issue(uuid,uuid,v2.digest,timestamptz,v2.digest,v2.brain_read_head) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.commit_brain_jwt_issue(uuid,uuid,v2.digest,timestamptz,v2.digest,v2.brain_read_head) TO v2_brain_broker;

CREATE FUNCTION v2.brain_forward_request_matches(t v2.brain_read_tickets,j v2.brain_jwt_issuances,
  req v2.brain_forward_request) RETURNS boolean
LANGUAGE sql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT ((req.invocation_digest,req.correlation_id,req.jwt_fingerprint,req.dataset_id,
      req.query_digest,req.search_mode,req.top_k,req.deadline) =
    (t.invocation_digest_v1,t.correlation_id,j.jwt_fingerprint,t.dataset_id,
      t.query_digest,t.search_mode,t.top_k,t.call_deadline)
    AND req.origin IS NOT NULL AND req.method = 'POST' AND req.path = '/api/v1/search'
    AND j.verified_subject = t.cognee_user_id) IS TRUE
$$;
ALTER FUNCTION v2.brain_forward_request_matches(v2.brain_read_tickets,v2.brain_jwt_issuances,v2.brain_forward_request)
  OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_forward_request_matches(v2.brain_read_tickets,v2.brain_jwt_issuances,v2.brain_forward_request)
  FROM PUBLIC;

-- The head is independently refreshed at dispatch and is not part of the HTTP request binding.
CREATE FUNCTION v2.brain_forward_request_digest(req v2.brain_forward_request) RETURNS v2.digest
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT encode(sha256(convert_to(v2.brain_registry_canonical_json(to_jsonb(req) - 'head' - 'deadline')
    || extract(epoch FROM req.deadline)::text,'UTF8')),'hex')::v2.digest
$$;
ALTER FUNCTION v2.brain_forward_request_digest(v2.brain_forward_request) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_forward_request_digest(v2.brain_forward_request) FROM PUBLIC;

CREATE FUNCTION v2.claim_brain_forward(handle_digest v2.digest, peer_workload v2.id, request_binding v2.brain_forward_request,
  dispatch_nonce_digest v2.digest, dispatch_xid xid8)
RETURNS TABLE (claim_id uuid, provider_instance v2.id, endpoint_id v2.id)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  t v2.brain_read_tickets%ROWTYPE;
  j v2.brain_jwt_issuances%ROWTYPE;
  incarnation bigint;
  environment v2.id := v2.brain_issuance_service_environment('v2_brain_ingress');
  key uuid;
BEGIN
  IF environment IS NULL THEN RETURN; END IF;
  incarnation := v2.brain_issuance_lock_gate(request_binding.head);
  IF incarnation IS NULL THEN RETURN; END IF;
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    JOIN v2.brain_jwt_issuances y USING (consume_id) WHERE y.handle_digest = claim_brain_forward.handle_digest;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM v2.brain_issuance_lock_keys(v2.brain_ticket_invocation(t),t.principal_id);
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    JOIN v2.brain_jwt_issuances y USING (consume_id) WHERE y.handle_digest = claim_brain_forward.handle_digest;
  IF NOT FOUND OR (t.registry_incarnation = incarnation AND t.inventory_digest = (request_binding.head).inventory_digest
      AND t.environment_id = environment AND t.workload_id = peer_workload
      AND dispatch_xid <> pg_current_xact_id() AND pg_xact_status(dispatch_xid) = 'in progress') IS NOT TRUE THEN RETURN; END IF;
  SELECT y.* INTO j FROM v2.brain_jwt_issuances y WHERE y.handle_digest = claim_brain_forward.handle_digest;
  IF v2.brain_forward_request_matches(t,j,request_binding) IS NOT TRUE THEN RETURN; END IF;
  IF least(j.expires_at,request_binding.deadline) <= clock_timestamp() THEN
    RAISE EXCEPTION 'brain_read_expired' USING ERRCODE = 'BR001';
  END IF;
  IF v2.brain_issuance_live(t,clock_timestamp()) IS NULL THEN RETURN; END IF;
  INSERT INTO v2.brain_forward_claims AS f
    (issuance_id,dispatch_nonce_digest,dispatch_xid,request_id,method,request_path,request_binding_digest,claimed_at)
  VALUES (j.issuance_id,claim_brain_forward.dispatch_nonce_digest,claim_brain_forward.dispatch_xid,
    request_binding.request_id,request_binding.method,
    request_binding.path,v2.brain_forward_request_digest(request_binding),clock_timestamp())
  ON CONFLICT DO NOTHING RETURNING f.claim_id INTO key;
  IF key IS NOT NULL THEN
    RETURN QUERY SELECT key,t.provider_instance,t.endpoint_id;
  END IF;
END
$$;
ALTER FUNCTION v2.claim_brain_forward(v2.digest,v2.id,v2.brain_forward_request,v2.digest,xid8)
  OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.claim_brain_forward(v2.digest,v2.id,v2.brain_forward_request,v2.digest,xid8) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claim_brain_forward(v2.digest,v2.id,v2.brain_forward_request,v2.digest,xid8) TO v2_brain_ingress;

CREATE FUNCTION v2.lock_brain_forward(claim_id uuid, dispatch_nonce_digest v2.digest,
  request_binding v2.brain_forward_request) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  t v2.brain_read_tickets%ROWTYPE;
  j v2.brain_jwt_issuances%ROWTYPE;
  f v2.brain_forward_claims%ROWTYPE;
  incarnation bigint;
  environment v2.id := v2.brain_issuance_service_environment('v2_brain_ingress');
BEGIN
  IF environment IS NULL THEN RETURN NULL; END IF;
  incarnation := v2.brain_issuance_lock_gate(request_binding.head);
  IF incarnation IS NULL THEN RETURN NULL; END IF;
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    JOIN v2.brain_jwt_issuances y USING (consume_id) JOIN v2.brain_forward_claims claim USING (issuance_id)
  WHERE claim.claim_id = lock_brain_forward.claim_id;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM v2.brain_issuance_lock_keys(v2.brain_ticket_invocation(t),t.principal_id);
  SELECT claim.* INTO f FROM v2.brain_forward_claims claim WHERE claim.claim_id = lock_brain_forward.claim_id;
  SELECT y.* INTO j FROM v2.brain_jwt_issuances y WHERE y.issuance_id = f.issuance_id;
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    WHERE c.consume_id = j.consume_id;
  IF (t.registry_incarnation = incarnation AND t.inventory_digest = (request_binding.head).inventory_digest
    AND t.environment_id = environment AND f.dispatch_nonce_digest = lock_brain_forward.dispatch_nonce_digest
    AND f.dispatch_xid = pg_current_xact_id() AND f.request_binding_digest = v2.brain_forward_request_digest(request_binding)
    AND v2.brain_forward_request_matches(t,j,request_binding)) IS NOT TRUE THEN RETURN NULL; END IF;
  IF least(j.expires_at,request_binding.deadline) <= clock_timestamp() THEN
    RAISE EXCEPTION 'brain_read_expired' USING ERRCODE = 'BR001';
  END IF;
  IF v2.brain_issuance_live(t,clock_timestamp()) IS NULL THEN RETURN NULL; END IF;
  RETURN least(j.expires_at,request_binding.deadline);
END
$$;
ALTER FUNCTION v2.lock_brain_forward(uuid,v2.digest,v2.brain_forward_request) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.lock_brain_forward(uuid,v2.digest,v2.brain_forward_request) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_brain_forward(uuid,v2.digest,v2.brain_forward_request) TO v2_brain_ingress;
-- The audit boundary exposes phase IDs, epochs and times for the bound administrative scope.
CREATE POLICY brain_read_ticket_audit_lookup ON v2.brain_read_tickets
  FOR SELECT TO v2_brain_issuance_definer USING (
    environment_id = v2.setting('environment') AND caller_scope_id = v2.selected_scope()
    AND v2.setting('role') IN ('owner','admin') AND v2.binding('goal_read'));

CREATE FUNCTION v2.read_brain_issuance_audit(brain_scope text, brain v2.id)
RETURNS TABLE (phase text, event_id uuid, generation bigint, credential_epoch bigint, grant_epoch bigint, recorded_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT event.phase,event.id,t.generation::bigint,t.credential_epoch::bigint,t.grant_epoch::bigint,event.at
  FROM v2.brain_read_tickets t LEFT JOIN v2.brain_ticket_consumptions c USING (ticket_id)
  LEFT JOIN v2.brain_jwt_issuances j USING (consume_id) LEFT JOIN v2.brain_forward_claims f USING (issuance_id)
  CROSS JOIN LATERAL (VALUES ('ticket_issued',t.ticket_id,t.issued_at),
    ('ticket_consumed',c.consume_id,c.consumed_at),('jwt_issued',j.issuance_id,j.issued_at),
    ('forward_claimed',f.claim_id,f.claimed_at)) event(phase,id,at)
  WHERE (t.environment_id,t.caller_scope_id,t.brain_scope_id,t.brain_id) =
    (v2.setting('environment'),v2.selected_scope(),brain_scope,brain)
    AND event.id IS NOT NULL AND v2.setting('role') IN ('owner','admin')
    AND v2.binding('goal_read') AND EXISTS (
      SELECT 1 FROM v2.recovery_gate g WHERE g.singleton AND g.is_open AND g.pending IS NULL AND NOT g.restore_required)
  ORDER BY event.at,event.id LIMIT 256
$$;
ALTER FUNCTION v2.read_brain_issuance_audit(text,v2.id) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.read_brain_issuance_audit(text,v2.id) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.read_brain_issuance_audit(text,v2.id) TO v2_app;

REVOKE CREATE ON SCHEMA v2 FROM v2_brain_issuance_definer;
