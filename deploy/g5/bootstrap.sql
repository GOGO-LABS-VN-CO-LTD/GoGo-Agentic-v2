-- Run in a transaction under the cluster bootstrap operator after checkDefaultMigrationHistory
-- verifies the ledger against the release registry in src/persistence/postgres.ts.
-- Login SCRAM verifiers arrive through a transaction-local parameter.
DO $bootstrap$
DECLARE
  groups constant text[] := ARRAY[
    'v2_owner', 'v2_policy', 'v2_provision', 'v2_runtime_admin', 'v2_recovery', 'v2_app',
    'v2_registry_controller', 'v2_credential_provisioner', 'v2_registry_audit',
    'v2_registry_route_writer', 'v2_registry_credential_writer', 'v2_brain_receipt_definer',
    'v2_brain_issuance_definer', 'v2_brain_inventory_definer', 'v2_brain_inventory_verifier',
    'v2_brain_broker', 'v2_brain_ingress'
  ];
  verifiers constant jsonb := current_setting('g5.bootstrap_verifiers')::jsonb;
  login_roles constant jsonb := '{
    "g5_migrate":["v2_owner"], "g5_provision":["v2_provision"],
    "g5_control":["v2_app","v2_runtime_admin"], "g5_exec_app":["v2_app"],
    "g5_recovery":["v2_recovery"], "g5_inventory_verifier":["v2_brain_inventory_verifier"],
    "g5_doctor":[]
  }'::jsonb || CASE WHEN verifiers ? 'g5_check_ingest' OR EXISTS (SELECT FROM pg_roles WHERE rolname='g5_check_ingest')
    THEN '{"g5_check_ingest":[]}'::jsonb ELSE '{}'::jsonb END
  -- #246: the delegation issuer is its own login with no group; it reaches only the 0102 entries.
  || CASE WHEN verifiers ? 'g5_delegation_issuer' OR EXISTS (SELECT FROM pg_roles WHERE rolname='g5_delegation_issuer')
    THEN '{"g5_delegation_issuer":[]}'::jsonb ELSE '{}'::jsonb END
  || CASE WHEN verifiers ? 'g5_delegation_attestor' OR EXISTS (SELECT FROM pg_roles WHERE rolname='g5_delegation_attestor')
    THEN '{"g5_delegation_attestor":[]}'::jsonb ELSE '{}'::jsonb END;
  -- Validate existing cluster roles for drift, but admit delegation logins only for a configured DSN pair.
  delegation_opt_in constant boolean := verifiers ?& ARRAY['g5_delegation_issuer','g5_delegation_attestor'];
  admitted_logins constant jsonb := CASE WHEN delegation_opt_in THEN login_roles
    ELSE login_roles - 'g5_delegation_issuer' - 'g5_delegation_attestor' END;
  owner_grants constant text[] := ARRAY[
    'v2_brain_receipt_definer', 'v2_brain_issuance_definer', 'v2_brain_inventory_definer',
    'v2_policy', 'v2_recovery', 'v2_registry_controller', 'v2_credential_provisioner', 'v2_registry_audit'
  ];
  names constant text[] := groups || ARRAY(SELECT jsonb_object_keys(login_roles));
  fresh text[] := '{}';
  role_name text;
  expected text[];
  actual text[];
  login_required boolean;
  inherit_required boolean;
  existing pg_roles%ROWTYPE;
BEGIN
  IF current_setting('server_version_num')::integer NOT BETWEEN 170000 AND 179999 THEN
    RAISE EXCEPTION 'g5_pg17_required';
  END IF;
  IF (verifiers ? 'g5_delegation_issuer') <> (verifiers ? 'g5_delegation_attestor') THEN
    RAISE EXCEPTION 'delegation_dsn_pair';
  END IF;
  FOR role_name IN SELECT unnest(names) LOOP
    login_required := login_roles ? role_name;
    inherit_required := role_name NOT IN ('g5_migrate', 'g5_provision', 'g5_control');
    SELECT * INTO existing FROM pg_roles WHERE rolname = role_name;
    IF NOT FOUND THEN
      fresh := array_append(fresh, role_name);
      CONTINUE;
    END IF;
    IF existing.rolcanlogin <> login_required OR existing.rolinherit <> inherit_required
      OR existing.rolsuper OR existing.rolcreaterole OR existing.rolcreatedb
      OR existing.rolreplication OR existing.rolbypassrls OR existing.rolconfig IS NOT NULL THEN
      RAISE EXCEPTION 'g5_role_drift';
    END IF;
    expected := CASE WHEN role_name = 'v2_owner' THEN owner_grants
      ELSE ARRAY(SELECT jsonb_array_elements_text(login_roles->role_name)) END;
    SELECT ARRAY(SELECT parent.rolname::text FROM pg_auth_members m JOIN pg_roles parent ON parent.oid = m.roleid
      WHERE m.member = existing.oid ORDER BY parent.rolname::text COLLATE "C") INTO actual;
    IF actual <> ARRAY(SELECT unnest(expected) COLLATE "C" ORDER BY 1)
      OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = existing.oid
        AND (m.admin_option OR NOT m.set_option OR m.inherit_option <> inherit_required)) THEN
      RAISE EXCEPTION 'g5_membership_drift';
    END IF;
  END LOOP;

  IF EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles target ON target.oid = m.roleid
    JOIN pg_roles member ON member.oid = m.member WHERE target.rolname = ANY(names)
    AND NOT member.rolname = ANY(names)) THEN
    RAISE EXCEPTION 'g5_membership_drift';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner
    WHERE r.rolname IN ('v2_app', 'g5_exec_app')) THEN
    RAISE EXCEPTION 'g5_app_ownership_drift';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace
    WHERE e.extname='vector' AND n.nspname <> 'public') THEN
    RAISE EXCEPTION 'g5_vector_schema_drift';
  END IF;

  FOREACH role_name IN ARRAY groups LOOP
    IF role_name = ANY(fresh) THEN EXECUTE format('CREATE ROLE %I NOLOGIN', role_name); END IF;
  END LOOP;
  IF 'v2_owner' = ANY(fresh) THEN
    GRANT v2_brain_receipt_definer, v2_brain_issuance_definer, v2_brain_inventory_definer TO v2_owner;
    GRANT v2_policy, v2_recovery, v2_registry_controller, v2_credential_provisioner, v2_registry_audit TO v2_owner;
  END IF;
  FOR role_name IN SELECT jsonb_object_keys(login_roles) LOOP
    IF role_name = ANY(fresh) THEN
      IF coalesce(verifiers->>role_name, '') !~ '^SCRAM-SHA-256[$]4096:[A-Za-z0-9+/]{22}==[$][A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{43}=$' THEN
        RAISE EXCEPTION 'g5_login_verifier_invalid';
      END IF;
      SELECT ARRAY(SELECT quote_ident(name) FROM jsonb_array_elements_text(login_roles->role_name) AS name) INTO expected;
      EXECUTE format('CREATE ROLE %I LOGIN %s%s PASSWORD %L', role_name,
        CASE WHEN role_name IN ('g5_migrate','g5_provision','g5_control') THEN 'NOINHERIT' ELSE 'INHERIT' END,
        CASE WHEN cardinality(expected) > 0 THEN ' IN ROLE ' || array_to_string(expected, ',') ELSE '' END,
        verifiers->>role_name);
    END IF;
  END LOOP;

  EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CREATE ON DATABASE %I TO v2_owner', current_database());
  -- Once migrated, database admission belongs to the restore custodian.
  IF to_regclass('public.v2_migration_history') IS NULL THEN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %s', current_database(),
      (SELECT string_agg(quote_ident(name), ',') FROM jsonb_object_keys(admitted_logins) AS name));
  ELSIF 'g5_doctor' = ANY(fresh) THEN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO g5_doctor', current_database());
  END IF;
  IF 'g5_check_ingest' = ANY(fresh) THEN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO g5_check_ingest', current_database());
  END IF;
  IF 'g5_delegation_attestor' = ANY(fresh) THEN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO g5_delegation_attestor', current_database());
  END IF;
  IF delegation_opt_in AND to_regprocedure('v2.issue_delegated_leaves(jsonb,text,jsonb,jsonb)') IS NOT NULL THEN
    GRANT USAGE ON SCHEMA v2 TO g5_delegation_attestor;
    GRANT EXECUTE ON FUNCTION v2.reserve_delegation(jsonb,jsonb), v2.issue_delegated_leaves(jsonb,text,jsonb,jsonb)
      TO g5_delegation_attestor;
  END IF;
  -- #246 B3 (0108): the verification leaf commit, its signer context and the delegated ingest, under the same opt-in.
  IF delegation_opt_in AND to_regprocedure('v2.issue_delegated_verification(jsonb,text,jsonb,jsonb)') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION v2.issue_delegated_verification(jsonb,text,jsonb,jsonb) TO g5_delegation_attestor;
    GRANT USAGE ON SCHEMA v2 TO g5_delegation_issuer;
    GRANT EXECUTE ON FUNCTION v2.delegation_verification_context(jsonb) TO g5_delegation_issuer;
    IF login_roles ? 'g5_check_ingest' THEN
      GRANT USAGE ON SCHEMA v2 TO g5_check_ingest;
      GRANT EXECUTE ON FUNCTION v2.record_delegated_verification(jsonb,jsonb) TO g5_check_ingest;
    END IF;
  END IF;
  IF 'g5_delegation_issuer' = ANY(fresh) THEN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO g5_delegation_issuer', current_database());
  END IF;
  IF delegation_opt_in THEN
    IF EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
      WHERE n.nspname='v2' AND p.proname='issue_delegated_leaves') THEN
      GRANT USAGE ON SCHEMA v2 TO g5_delegation_issuer;
      GRANT EXECUTE ON FUNCTION v2.delegation_issue_context(jsonb), v2.delegation_environment() TO g5_delegation_issuer;
      GRANT SELECT ON v2.delegation_envelopes, v2.delegation_reservations, v2.delegation_issuances TO g5_delegation_issuer;
    END IF;
  END IF;
  IF login_roles ? 'g5_check_ingest' THEN
    IF EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
      WHERE n.nspname='v2' AND p.proname='record_g5_verification') THEN
      GRANT USAGE ON SCHEMA v2 TO g5_check_ingest;
      GRANT EXECUTE ON FUNCTION v2.record_g5_verification(jsonb,text,v2.digest), v2.lock_open_gate(text,text),
        v2.control_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text) TO g5_check_ingest;
      GRANT SELECT (singleton,environment_id,spki_digest,spki) ON v2.g5_owner_key_pin TO g5_check_ingest;
    END IF;
  END IF;
  REVOKE CREATE ON SCHEMA public FROM PUBLIC;
  GRANT CREATE ON SCHEMA public TO v2_owner;
  CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public;
END
$bootstrap$;
