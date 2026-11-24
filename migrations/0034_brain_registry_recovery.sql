-- A-06: keep acknowledged Brain registry revocations effective across application DB restore.
-- The signed journal and witness remain outside the PostgreSQL/Temporal restore set.

GRANT CREATE ON SCHEMA v2 TO v2_policy, v2_recovery, v2_registry_controller, v2_credential_provisioner;
GRANT EXECUTE ON FUNCTION v2.brain_registry_canonical_json(jsonb)
  TO v2_recovery, v2_policy, v2_credential_provisioner;

ALTER TABLE v2.denials DROP CONSTRAINT denials_kind_check;
ALTER TABLE v2.denials ADD CONSTRAINT denials_kind_check CHECK (kind IN (
  'revoke_grant','tombstone_document',
  'revoke_brain_route_generation','revoke_brain_principal_credential'
));

ALTER TABLE v2.recovery_gate
  ADD COLUMN registry_incarnation v2.counter NOT NULL DEFAULT 1 CHECK (registry_incarnation > 0);

-- Recovery may advance the journal projection, but restore identity is writable only through the proof-bearing helpers.
REVOKE UPDATE ON v2.recovery_gate FROM v2_recovery;
GRANT UPDATE (is_open, pending, watermark, head) ON v2.recovery_gate TO v2_recovery;

CREATE FUNCTION v2.begin_registry_restore() RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE held v2.recovery_gate%ROWTYPE;
BEGIN
  SELECT * INTO held FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  UPDATE v2.recovery_gate SET
    is_open = false,
    restore_required = true,
    registry_incarnation = CASE WHEN held.restore_required THEN held.registry_incarnation
      ELSE held.registry_incarnation + 1 END
  WHERE singleton;
  RETURN CASE WHEN held.restore_required THEN held.registry_incarnation ELSE held.registry_incarnation + 1 END;
END
$$;
ALTER FUNCTION v2.begin_registry_restore() OWNER TO v2_owner;
REVOKE ALL ON FUNCTION v2.begin_registry_restore() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.begin_registry_restore() TO v2_recovery;

CREATE FUNCTION v2.complete_registry_restore(
  expected_watermark bigint, expected_head text, expected_incarnation bigint
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE completed boolean;
BEGIN
  UPDATE v2.recovery_gate SET is_open=true, pending=NULL, restore_required=false
  WHERE singleton AND NOT is_open AND restore_required
    AND watermark=expected_watermark AND head=expected_head
    AND registry_incarnation=expected_incarnation
  RETURNING true INTO completed;
  RETURN COALESCE(completed, false);
END
$$;
ALTER FUNCTION v2.complete_registry_restore(bigint,text,bigint) OWNER TO v2_owner;
REVOKE ALL ON FUNCTION v2.complete_registry_restore(bigint,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.complete_registry_restore(bigint,text,bigint) TO v2_recovery;

CREATE TABLE v2.brain_registry_denials (
  sequence v2.counter PRIMARY KEY REFERENCES v2.denials(sequence),
  entry_hash v2.digest NOT NULL,
  command_id v2.id NOT NULL UNIQUE,
  command_digest v2.digest NOT NULL,
  kind text NOT NULL CHECK (kind IN (
    'revoke_brain_route_generation','revoke_brain_principal_credential'
  )),
  environment_id v2.id NOT NULL,
  caller_scope_id text NOT NULL REFERENCES v2.scopes(scope_id),
  brain_scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  generation v2.counter NOT NULL CHECK (generation > 0),
  expected_status text,
  principal_id v2.id,
  actor_id v2.id,
  expected_epoch v2.counter,
  marker_epoch v2.counter,
  event_id uuid NOT NULL UNIQUE,
  idempotency_key v2.id NOT NULL,
  requester_actor_id v2.id NOT NULL,
  requester_principal_id v2.id NOT NULL,
  correlation_id v2.id NOT NULL,
  reason v2.id NOT NULL,
  grant_id v2.id,
  grant_revision v2.counter,
  grant_epoch v2.counter,
  baseline boolean NOT NULL DEFAULT false,
  -- 'orphaned': the target was absent from the restored snapshot; the row stays as a permanent tuple tombstone.
  replay_outcome text NOT NULL DEFAULT 'applied' CHECK (
    replay_outcome IN ('applied','orphaned') OR
    (kind='revoke_brain_route_generation' AND replay_outcome='applied_requester_absent')),
  denial jsonb NOT NULL,
  CONSTRAINT brain_registry_denial_command UNIQUE (environment_id, caller_scope_id, idempotency_key),
  -- Every typed column the triggers and proofs use is derived from the signed entry, never edited apart from it.
  CONSTRAINT brain_registry_denial_typed CHECK (
    kind = denial->>'kind' AND command_id = denial->>'commandId' AND command_digest = denial->>'commandDigest'
    AND environment_id = denial->>'environmentId' AND caller_scope_id = denial->>'callerScopeId'
    AND brain_scope_id = denial->>'brainScopeId' AND brain_id = denial->>'brainId'
    AND generation = (denial->>'generation')::bigint
    AND expected_status IS NOT DISTINCT FROM denial->>'expectedStatus'
    AND principal_id IS NOT DISTINCT FROM denial->>'principalId' AND actor_id IS NOT DISTINCT FROM denial->>'actorId'
    AND expected_epoch IS NOT DISTINCT FROM (denial->>'expectedEpoch')::bigint
    AND marker_epoch IS NOT DISTINCT FROM (denial->>'markerEpoch')::bigint
    AND event_id = (denial->>'eventId')::uuid AND idempotency_key = denial->>'idempotencyKey'
    AND requester_actor_id = denial#>>'{requester,actorId}'
    AND requester_principal_id = denial#>>'{requester,principalId}'
    AND correlation_id = denial->>'correlationId' AND reason = denial->>'reason'
    AND grant_id IS NOT DISTINCT FROM denial#>>'{grant,grantId}'
    AND grant_revision IS NOT DISTINCT FROM (denial#>>'{grant,revision}')::bigint
    AND grant_epoch IS NOT DISTINCT FROM (denial#>>'{grant,revokeEpoch}')::bigint
    AND baseline = COALESCE((denial->>'baseline')::boolean, false)
  ),
  CONSTRAINT brain_registry_denial_shape CHECK (
    (kind='revoke_brain_route_generation'
      AND expected_status IN ('staged','active','quiesced','revoked')
      AND (expected_status='revoked') = baseline
      AND jsonb_typeof(denial->'affectedCredentials')='array'
      AND num_nonnulls(principal_id,actor_id,expected_epoch,marker_epoch,grant_id,grant_revision,grant_epoch)=0)
    OR
    (kind='revoke_brain_principal_credential'
      AND expected_status IS NULL
      AND num_nonnulls(principal_id,actor_id,expected_epoch,marker_epoch,grant_id,grant_revision,grant_epoch)=7
      AND marker_epoch=expected_epoch+1)
  )
);
CREATE UNIQUE INDEX brain_registry_route_denial_target ON v2.brain_registry_denials
  (environment_id,caller_scope_id,brain_scope_id,brain_id,generation)
  WHERE kind='revoke_brain_route_generation';
CREATE UNIQUE INDEX brain_registry_credential_denial_target ON v2.brain_registry_denials
  (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,expected_epoch)
  WHERE kind='revoke_brain_principal_credential';

CREATE TABLE v2.brain_registry_recovery_receipts (
  command_id v2.id PRIMARY KEY,
  command_digest v2.digest NOT NULL,
  kind text NOT NULL CHECK (kind IN (
    'revoke_brain_route_generation','revoke_brain_principal_credential'
  )),
  target_digest v2.digest NOT NULL,
  environment_id v2.id NOT NULL,
  caller_scope_id text NOT NULL REFERENCES v2.scopes(scope_id),
  requester_actor_id v2.id NOT NULL,
  requester_principal_id v2.id NOT NULL,
  denial jsonb NOT NULL,
  authorized_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (environment_id,caller_scope_id,command_id)
);

-- A credential mapping closed by a signed revoke but absent from the restored snapshot: its native Cognee revoke
-- is still owed, so the principal gets no new active credential on this registry key until a custodian resolves it.
CREATE TABLE v2.brain_registry_native_revocations (
  environment_id v2.id NOT NULL,
  caller_scope_id text NOT NULL,
  brain_scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  generation v2.counter NOT NULL,
  principal_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  credential_epoch v2.counter NOT NULL,
  grant_id v2.id NOT NULL,
  grant_revision v2.counter NOT NULL,
  grant_epoch v2.counter NOT NULL,
  sequence v2.counter NOT NULL REFERENCES v2.brain_registry_denials(sequence),
  PRIMARY KEY (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, principal_id, credential_epoch)
);
ALTER TABLE v2.brain_registry_native_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_registry_native_revocations FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.brain_registry_native_revocations FROM PUBLIC;
CREATE POLICY brain_native_revocation_record ON v2.brain_registry_native_revocations
  FOR INSERT TO v2_credential_provisioner WITH CHECK (true);
CREATE POLICY brain_native_revocation_lookup ON v2.brain_registry_native_revocations
  FOR SELECT TO v2_credential_provisioner, v2_policy, v2_recovery USING (true);
GRANT INSERT, SELECT ON v2.brain_registry_native_revocations TO v2_credential_provisioner;
GRANT SELECT ON v2.brain_registry_native_revocations TO v2_policy, v2_recovery;

ALTER TABLE v2.brain_registry_denials ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_registry_denials FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_registry_recovery_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_registry_recovery_receipts FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.brain_registry_denials, v2.brain_registry_recovery_receipts FROM PUBLIC;
CREATE POLICY brain_registry_denial_recovery ON v2.brain_registry_denials TO v2_recovery
  USING (true) WITH CHECK (true);
CREATE POLICY brain_registry_receipt_route_insert ON v2.brain_registry_recovery_receipts
  FOR INSERT TO v2_registry_controller WITH CHECK (kind='revoke_brain_route_generation');
CREATE POLICY brain_registry_receipt_credential_insert ON v2.brain_registry_recovery_receipts
  FOR INSERT TO v2_credential_provisioner WITH CHECK (kind='revoke_brain_principal_credential');
CREATE POLICY brain_registry_receipt_route_read ON v2.brain_registry_recovery_receipts
  FOR SELECT TO v2_registry_controller USING (kind='revoke_brain_route_generation');
CREATE POLICY brain_registry_receipt_credential_read ON v2.brain_registry_recovery_receipts
  FOR SELECT TO v2_credential_provisioner USING (kind='revoke_brain_principal_credential');
CREATE POLICY brain_registry_receipt_policy_read ON v2.brain_registry_recovery_receipts
  FOR SELECT TO v2_policy USING (true);
GRANT SELECT, INSERT ON v2.brain_registry_denials TO v2_recovery;
GRANT UPDATE (replay_outcome) ON v2.brain_registry_denials TO v2_recovery;
GRANT INSERT ON v2.brain_registry_recovery_receipts TO v2_registry_controller, v2_credential_provisioner;
GRANT SELECT (command_id,command_digest,kind,target_digest,environment_id,caller_scope_id,
  requester_actor_id,requester_principal_id,denial)
  ON v2.brain_registry_recovery_receipts TO v2_registry_controller, v2_credential_provisioner;
GRANT SELECT (command_id,command_digest,kind,target_digest,environment_id,caller_scope_id,
  requester_actor_id,requester_principal_id,denial)
  ON v2.brain_registry_recovery_receipts TO v2_policy;

-- PostgreSQL retains decimal scale in jsonb. JavaScript serializes the schema's safe integers
-- without it. Normalize only numeric values at the writer's numeric fields, before hashing or projecting.
CREATE FUNCTION v2.brain_registry_writer_body(body jsonb) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
DECLARE field text; parts text[]; value jsonb;
BEGIN
  FOREACH field IN ARRAY ARRAY['scope.version','generation','expectedEpoch','markerEpoch','grant.revision','grant.revokeEpoch'] LOOP
    parts := string_to_array(field,'.');
    value := body #> parts;
    IF jsonb_typeof(value)='number' THEN
      body := jsonb_set(body,parts,to_jsonb(trim_scale(value::numeric)),false);
    END IF;
  END LOOP;
  RETURN body;
END
$$;
REVOKE ALL ON FUNCTION v2.brain_registry_writer_body(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_writer_body(jsonb) TO v2_registry_controller, v2_credential_provisioner;

-- JSON primitives shared by the SQL boundary. ->> alone would coerce numbers and booleans to text.
CREATE FUNCTION v2.brain_registry_json_id(value jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
  SELECT jsonb_typeof(value)='string' AND (value #>> '{}') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
$$;
CREATE FUNCTION v2.brain_registry_json_counter(value jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
  SELECT CASE WHEN jsonb_typeof(value)='number' THEN
    value::numeric BETWEEN 0 AND 9007199254740991 AND trunc(value::numeric)=value::numeric
    ELSE false END
$$;
CREATE FUNCTION v2.brain_registry_json_scope(scope_body jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, v2 AS $$
  SELECT jsonb_typeof(scope_body)='object' AND scope_body->'version'='1'::jsonb
    AND CASE scope_body->>'kind'
      WHEN 'personal_domain' THEN scope_body - ARRAY['version','kind','personalDomainId']='{}'::jsonb
        AND v2.brain_registry_json_id(scope_body->'personalDomainId')
      WHEN 'organization' THEN scope_body - ARRAY['version','kind','organizationId','workspaceId','productId']='{}'::jsonb
        AND v2.brain_registry_json_id(scope_body->'organizationId')
        AND (NOT scope_body ? 'workspaceId' OR v2.brain_registry_json_id(scope_body->'workspaceId'))
        AND (NOT scope_body ? 'productId' OR (scope_body ? 'workspaceId' AND v2.brain_registry_json_id(scope_body->'productId')))
      ELSE false END
$$;
REVOKE ALL ON FUNCTION v2.brain_registry_json_id(jsonb), v2.brain_registry_json_counter(jsonb),
  v2.brain_registry_json_scope(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_json_id(jsonb), v2.brain_registry_json_counter(jsonb),
  v2.brain_registry_json_scope(jsonb) TO v2_recovery, v2_policy, v2_registry_controller, v2_credential_provisioner;

CREATE FUNCTION v2.brain_registry_recovery_denial_valid(candidate jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT jsonb_typeof(candidate)='object'
    AND candidate->>'kind' IN ('revoke_brain_route_generation','revoke_brain_principal_credential')
    AND candidate->>'commandId' ~ '^[0-9a-f]{64}$'
    AND candidate->>'commandDigest' ~ '^[0-9a-f]{64}$'
    AND NOT EXISTS (SELECT 1 FROM unnest(ARRAY['environmentId','brainId','targetId','idempotencyKey','correlationId','reason']) k
      WHERE v2.brain_registry_json_id(candidate->k) IS NOT TRUE)
    AND jsonb_typeof(candidate->'commandId')='string' AND jsonb_typeof(candidate->'commandDigest')='string'
    AND jsonb_typeof(candidate->'eventId')='string'
    AND (candidate->>'eventId' ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
      OR candidate->>'eventId' IN ('00000000-0000-0000-0000-000000000000','ffffffff-ffff-ffff-ffff-ffffffffffff'))
    AND NOT EXISTS (SELECT 1 FROM unnest(ARRAY['callerScopeId','brainScopeId']) k
      WHERE jsonb_typeof(candidate->k) IS DISTINCT FROM 'string'
        OR length(regexp_replace((candidate->>k) COLLATE "C", U&'[\+010000-\+10FFFF]', 'xx','g')) NOT BETWEEN 1 AND 1024)
    AND v2.brain_registry_json_scope(candidate->'scope')
    AND v2.brain_registry_json_id(candidate#>'{requester,actorId}')
    AND v2.brain_registry_json_id(candidate#>'{requester,principalId}')
    AND v2.json_scope(candidate->'scope')=candidate->>'callerScopeId'
    AND candidate->'requester'=jsonb_build_object(
      'actorId',candidate#>>'{requester,actorId}','principalId',candidate#>>'{requester,principalId}')
    AND v2.brain_registry_json_counter(candidate->'generation')
    AND candidate->'generation' > '0'::jsonb
    AND candidate->>'commandId'=encode(sha256(convert_to(v2.brain_registry_canonical_json(jsonb_build_object(
      'namespace','brain_registry_recovery','environmentId',candidate->>'environmentId',
      'callerScopeId',candidate->>'callerScopeId','idempotencyKey',candidate->>'idempotencyKey'
    )), 'UTF8')), 'hex')
    -- The client digest binds intent; affectedCredentials is the server-observed cohort added under the route lock.
    AND candidate->>'commandDigest'=encode(sha256(convert_to(
      v2.brain_registry_canonical_json(candidate-'commandDigest'-'affectedCredentials'), 'UTF8')), 'hex')
    AND (NOT candidate ? 'baseline' OR candidate->'baseline'='true'::jsonb)
    AND (
      (candidate->>'kind'='revoke_brain_route_generation'
        AND candidate-ARRAY['kind','commandId','commandDigest','scope','targetId','environmentId','callerScopeId',
          'brainScopeId','brainId','generation','idempotencyKey','eventId','requester','correlationId','reason',
          'expectedStatus','baseline','affectedCredentials']='{}'::jsonb
        AND candidate->>'targetId'=candidate->>'brainId'
        AND candidate->>'expectedStatus' IN ('staged','active','quiesced','revoked')
        AND (candidate->>'expectedStatus'='revoked') = (candidate ? 'baseline')
        AND (NOT candidate ? 'affectedCredentials' OR (jsonb_typeof(candidate->'affectedCredentials')='array'
          AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(candidate->'affectedCredentials') item WHERE
            jsonb_typeof(item)<>'object'
            OR item-ARRAY['principalId','actorId','credentialEpoch','grantId','grantRevision','grantEpoch']<>'{}'::jsonb
            OR num_nonnulls(item->>'principalId',item->>'actorId',item->>'credentialEpoch',item->>'grantId',
              item->>'grantRevision',item->>'grantEpoch')<>6
            OR NOT EXISTS (SELECT 1 WHERE v2.brain_registry_json_id(item->'principalId')
              AND v2.brain_registry_json_id(item->'actorId') AND v2.brain_registry_json_id(item->'grantId')
              AND v2.brain_registry_json_counter(item->'credentialEpoch') AND v2.brain_registry_json_counter(item->'grantRevision')
              AND v2.brain_registry_json_counter(item->'grantEpoch'))))))
      OR
      (candidate->>'kind'='revoke_brain_principal_credential'
        AND candidate-ARRAY['kind','commandId','commandDigest','scope','targetId','environmentId','callerScopeId',
          'brainScopeId','brainId','generation','idempotencyKey','eventId','requester','correlationId','reason',
          'principalId','actorId','expectedEpoch','markerEpoch','grant','baseline']='{}'::jsonb
        AND candidate->>'targetId'=candidate->>'principalId'
        AND v2.brain_registry_json_id(candidate->'principalId') AND v2.brain_registry_json_id(candidate->'actorId')
        AND v2.brain_registry_json_counter(candidate->'expectedEpoch') AND v2.brain_registry_json_counter(candidate->'markerEpoch')
        AND v2.brain_registry_json_id(candidate#>'{grant,grantId}')
        AND v2.brain_registry_json_counter(candidate#>'{grant,revision}')
        AND v2.brain_registry_json_counter(candidate#>'{grant,revokeEpoch}')
        AND CASE WHEN jsonb_typeof(candidate->'expectedEpoch')='number' AND jsonb_typeof(candidate->'markerEpoch')='number'
          THEN (candidate->'markerEpoch')::numeric=(candidate->'expectedEpoch')::numeric+1 ELSE false END
        AND jsonb_typeof(candidate->'grant')='object'
        AND (candidate->'grant')-ARRAY['grantId','revision','revokeEpoch']='{}'::jsonb)
    )
$$;
ALTER FUNCTION v2.brain_registry_recovery_denial_valid(jsonb) OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.brain_registry_recovery_denial_valid(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_recovery_denial_valid(jsonb)
  TO v2_recovery, v2_policy, v2_registry_controller, v2_credential_provisioner;

CREATE FUNCTION v2.brain_registry_gate_open() RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT is_open AND NOT restore_required FROM v2.recovery_gate WHERE singleton FOR SHARE
$$;
ALTER FUNCTION v2.brain_registry_gate_open() OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.brain_registry_gate_open() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_gate_open()
  TO v2_policy,v2_registry_controller,v2_credential_provisioner,v2_app,v2_registry_audit;

-- Writer identity (entry role is checked by EXECUTE grants on the caller's own login): settings, scope and Brain.
-- The 0033 binding('command') check needs an open gate; resuming one's own pending command is checked by the
-- authorizers under the gate lock instead.
CREATE FUNCTION v2.brain_registry_writer_identity(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT target_environment=v2.setting('environment')
    AND caller_scope=v2.selected_scope()
    AND v2.setting('purpose')='access-control'
    AND v2.setting('role') IN ('owner','admin')
    AND EXISTS (SELECT 1 FROM v2.memberships m CROSS JOIN v2.deployment d
      WHERE d.environment_id=v2.setting('environment') AND d.policy_digest=v2.setting('policy')
      AND m.scope_id=v2.selected_scope() AND m.active
      AND m.actor_id=v2.setting('actor') AND m.principal_id=v2.setting('principal') AND m.role=v2.setting('role')
      AND m.epoch::text=v2.setting('epoch') AND v2.setting('purpose')=ANY(m.purposes) AND 'command'=ANY(m.privileges))
    AND split_part(caller_scope,'|',4)<>''
    AND split_part(target_brain_scope,'|',1)<>'personal_domain'
    AND split_part(caller_scope,'|',2)=split_part(target_brain_scope,'|',2)
    AND (target_brain_scope=caller_scope
      OR (split_part(target_brain_scope,'|',3)='' AND split_part(target_brain_scope,'|',4)=''))
    AND EXISTS (SELECT 1 FROM v2.brains b
      WHERE (b.scope_id,b.brain_id)=(target_brain_scope,target_brain))
$$;
ALTER FUNCTION v2.brain_registry_writer_identity(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_writer_identity(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_writer_identity(text,text,text,text)
  TO v2_registry_controller, v2_credential_provisioner;

-- S-01/F-06: everything a replay inserts under a unique key is checked before a denial can reach the journal.
CREATE FUNCTION v2.brain_registry_identity_taken(
  target_event text, target_environment text, caller_scope text, command_key text, root_key text
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.denials d WHERE d.command_id=command_key)
    OR EXISTS (SELECT 1 FROM v2.brain_provider_events e WHERE e.event_id::text=lower(target_event))
    OR EXISTS (SELECT 1 FROM v2.brain_registry_denials d WHERE lower(d.denial->>'eventId')=lower(target_event))
    OR EXISTS (SELECT 1 FROM v2.brain_provider_events e WHERE (e.environment_id,e.caller_scope_id)=(target_environment,caller_scope)
      AND e.idempotency_key IN (command_key, root_key))
    OR EXISTS (SELECT 1 FROM v2.brain_registry_denials d WHERE d.denial->>'commandId'=command_key
      OR (d.denial->>'environmentId',d.denial->>'callerScopeId',d.denial->>'idempotencyKey')=
        (target_environment,caller_scope,root_key))
$$;
ALTER FUNCTION v2.brain_registry_identity_taken(text,text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_identity_taken(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_identity_taken(text,text,text,text,text)
  TO v2_registry_controller, v2_credential_provisioner;

CREATE FUNCTION v2.brain_registry_member_exists(scope text, principal text, actor text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id,m.principal_id,m.actor_id)=(scope,principal,actor))
$$;
ALTER FUNCTION v2.brain_registry_member_exists(text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_member_exists(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_member_exists(text,text,text) TO v2_registry_controller;

-- Whether the gate is in a restore (replay definers cannot read the gate row themselves).
CREATE FUNCTION v2.brain_registry_restoring() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT restore_required FROM v2.recovery_gate WHERE singleton
$$;
ALTER FUNCTION v2.brain_registry_restoring() OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_restoring() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_restoring() TO v2_registry_controller, v2_credential_provisioner;

-- Takes the recovery lock and the gate row for an authorizer (its owner cannot lock the gate itself).
CREATE FUNCTION v2.brain_registry_lock_gate() RETURNS SETOF v2.recovery_gate
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(171, 2);
  RETURN QUERY SELECT * FROM v2.recovery_gate WHERE singleton FOR UPDATE;
END
$$;
ALTER FUNCTION v2.brain_registry_lock_gate() OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.brain_registry_lock_gate() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_lock_gate() TO v2_registry_controller, v2_credential_provisioner;

-- Opens the registry pending inside the authorizer's own transaction (receipt + pending commit together).
CREATE FUNCTION v2.brain_registry_open_pending(final jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  UPDATE v2.recovery_gate SET is_open=false, pending=final
  WHERE singleton AND is_open AND pending IS NULL AND NOT restore_required;
  IF NOT FOUND THEN RAISE EXCEPTION 'recovery_required' USING ERRCODE='40001'; END IF;
END
$$;
ALTER FUNCTION v2.brain_registry_open_pending(jsonb) OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.brain_registry_open_pending(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_open_pending(jsonb) TO v2_registry_controller, v2_credential_provisioner;

-- F-04: the credential cohort a route revoke closes, observed under the route lock and signed with the entry.
CREATE FUNCTION v2.brain_route_revocation_cohort(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text, target_generation bigint
) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE(jsonb_agg(jsonb_build_object('principalId',c.principal_id,'actorId',c.actor_id,
      'credentialEpoch',c.credential_epoch,'grantId',c.grant_id,'grantRevision',c.grant_revision,
      'grantEpoch',c.grant_epoch) ORDER BY c.principal_id, c.credential_epoch), '[]'::jsonb)
  FROM v2.brain_principal_credentials c
  WHERE (c.environment_id,c.caller_scope_id,c.brain_scope_id,c.brain_id,c.generation)=
    (target_environment,caller_scope,target_brain_scope,target_brain,target_generation)
    AND c.status IN ('active','revocation_pending')
$$;
ALTER FUNCTION v2.brain_route_revocation_cohort(text,text,text,text,bigint) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.brain_route_revocation_cohort(text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_route_revocation_cohort(text,text,text,text,bigint) TO v2_registry_controller;

-- Records owed native revokes for signed cohort/credential targets that the restored snapshot does not contain.
CREATE FUNCTION v2.brain_registry_record_native_revocations(denial_sequence bigint, denial jsonb, items jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  -- Callers are the two replay definers; the sequence FK ties every row to its signed projection.
  INSERT INTO v2.brain_registry_native_revocations
    (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,actor_id,credential_epoch,
      grant_id,grant_revision,grant_epoch,sequence)
  SELECT denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
    (denial->>'generation')::bigint,item->>'principalId',item->>'actorId',(item->>'credentialEpoch')::bigint,
    item->>'grantId',(item->>'grantRevision')::bigint,(item->>'grantEpoch')::bigint,denial_sequence
  FROM jsonb_array_elements(items) item
  WHERE NOT EXISTS (SELECT 1 FROM v2.brain_principal_credentials c WHERE
    (c.environment_id,c.caller_scope_id,c.brain_scope_id,c.brain_id,c.generation,c.principal_id,c.credential_epoch)=
    (denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
      (denial->>'generation')::bigint,item->>'principalId',(item->>'credentialEpoch')::bigint))
  ON CONFLICT DO NOTHING;
END
$$;
ALTER FUNCTION v2.brain_registry_record_native_revocations(bigint,jsonb,jsonb) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.brain_registry_record_native_revocations(bigint,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_record_native_revocations(bigint,jsonb,jsonb) TO v2_registry_controller;

CREATE OR REPLACE FUNCTION v2.brain_registry_writer_authorized(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text
) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.brain_registry_gate_open()
    AND target_environment=v2.setting('environment')
    AND caller_scope=v2.selected_scope()
    AND v2.setting('purpose')='access-control'
    AND v2.setting('role') IN ('owner','admin')
    AND v2.binding('command')
    AND split_part(caller_scope,'|',4)<>''
    AND split_part(target_brain_scope,'|',1)<>'personal_domain'
    AND split_part(caller_scope,'|',2)=split_part(target_brain_scope,'|',2)
    AND (target_brain_scope=caller_scope
      OR (split_part(target_brain_scope,'|',3)='' AND split_part(target_brain_scope,'|',4)=''))
    AND EXISTS (SELECT 1 FROM v2.brains b
      WHERE (b.scope_id,b.brain_id)=(target_brain_scope,target_brain))
$$;
ALTER FUNCTION v2.brain_registry_writer_authorized(text,text,text,text) OWNER TO v2_policy;

CREATE OR REPLACE FUNCTION v2.brain_registry_scope_authorized(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text
) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.brain_registry_gate_open()
    AND target_environment=v2.setting('environment')
    AND caller_scope=v2.selected_scope()
    AND v2.setting('purpose')='reason' AND v2.setting('action')='read'
    AND v2.binding('read')
    AND split_part(caller_scope,'|',4)<>''
    AND split_part(target_brain_scope,'|',1)<>'personal_domain'
    AND split_part(caller_scope,'|',2)=split_part(target_brain_scope,'|',2)
    AND (target_brain_scope=caller_scope
      OR (split_part(target_brain_scope,'|',3)='' AND split_part(target_brain_scope,'|',4)=''))
    AND v2.brain_registry_reason_grant(target_brain_scope,target_brain)
$$;
ALTER FUNCTION v2.brain_registry_scope_authorized(text,text,text,text) OWNER TO v2_policy;

-- Both proof paths use the ACK of the exact native mapping.
CREATE FUNCTION v2.brain_registry_credential_closed(held v2.brain_principal_credentials) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2 AS $$
  SELECT held.status='revocation_pending' OR (held.status='revoked' AND EXISTS (
    SELECT 1 FROM v2.brain_provider_events ack WHERE
      (ack.event_type,ack.reason,ack.environment_id,ack.caller_scope_id,ack.brain_scope_id,ack.brain_id,
       ack.generation,ack.principal_id,ack.actor_id,ack.credential_epoch,ack.grant_id,ack.grant_revision,ack.grant_epoch)=
      ('reconciled','credential_revocation_ack',held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,
       held.generation,held.principal_id,held.actor_id,held.credential_epoch,held.grant_id,held.grant_revision,held.grant_epoch)))
$$;
REVOKE ALL ON FUNCTION v2.brain_registry_credential_closed(v2.brain_principal_credentials) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_credential_closed(v2.brain_principal_credentials) TO v2_policy, v2_credential_provisioner;

-- On import the marker must belong to the historical revoke event. On replay a snapshot before
-- that revoke gets a marker written by the journal command itself.
CREATE FUNCTION v2.brain_registry_marker_matches(body jsonb, importing boolean) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2 AS $$
  SELECT EXISTS (SELECT 1 FROM v2.brain_principal_credentials m WHERE
    (m.environment_id,m.caller_scope_id,m.brain_scope_id,m.brain_id,m.generation,m.principal_id,m.actor_id,
      m.credential_epoch,m.grant_id,m.grant_revision,m.grant_epoch,m.status)=
    (body->>'environmentId',body->>'callerScopeId',body->>'brainScopeId',body->>'brainId',(body->>'generation')::bigint,
      body->>'principalId',body->>'actorId',(body->>'markerEpoch')::bigint,body#>>'{grant,grantId}',
      (body#>>'{grant,revision}')::bigint,(body#>>'{grant,revokeEpoch}')::bigint,'revoked')
    AND ((NOT importing AND (m.provision_command_id,m.provision_command_digest)=(body->>'commandId',body->>'commandDigest'))
      OR (body ? 'baseline' AND EXISTS (SELECT 1 FROM v2.brain_provider_events e WHERE
        (e.idempotency_key,e.command_digest,e.event_type,e.environment_id,e.caller_scope_id,e.brain_scope_id,
          e.brain_id,e.generation,e.principal_id,e.actor_id,e.credential_epoch,e.grant_id,e.grant_revision,e.grant_epoch)=
        (m.provision_command_id,m.provision_command_digest,'credential_revoke_requested',m.environment_id,m.caller_scope_id,
          m.brain_scope_id,m.brain_id,m.generation,m.principal_id,m.actor_id,m.credential_epoch,m.grant_id,m.grant_revision,m.grant_epoch)))))
$$;
REVOKE ALL ON FUNCTION v2.brain_registry_marker_matches(jsonb,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_marker_matches(jsonb,boolean) TO v2_policy, v2_credential_provisioner;

-- F-03: each authorizer runs on the caller's own login under its kind's entry role (EXECUTE is granted to
-- that writer role only). It takes the recovery lock and the gate row, checks CAS and every replay key, writes
-- the receipt and opens the pending in one transaction (design §1). Recovery then appends and replays.
CREATE FUNCTION v2.authorize_brain_route_recovery(denial jsonb, expected_watermark bigint, expected_head text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
#variable_conflict use_variable
DECLARE held v2.recovery_gate%ROWTYPE; route_status text; projected jsonb; final jsonb; computed_target_digest text;
  env text := denial->>'environmentId'; caller text := denial->>'callerScopeId';
  brain_scope text := denial->>'brainScopeId'; brain text := denial->>'brainId';
  gen bigint; is_baseline boolean := denial ? 'baseline';
BEGIN
  denial := v2.brain_registry_writer_body(denial);
  IF denial->>'kind' IS DISTINCT FROM 'revoke_brain_route_generation' OR denial ? 'affectedCredentials'
      OR v2.brain_registry_recovery_denial_valid(denial) IS NOT TRUE
      OR (denial#>>'{requester,actorId}',denial#>>'{requester,principalId}') IS DISTINCT FROM
         (v2.setting('actor'),v2.setting('principal')) THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE='42501';
  END IF;
  gen := (denial->>'generation')::bigint;
  SELECT * INTO held FROM v2.brain_registry_lock_gate();
  IF v2.brain_registry_writer_identity(env,caller,brain_scope,brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE='42501';
  END IF;
  IF NOT held.is_open AND NOT held.restore_required AND held.pending->>'commandId' = denial->>'commandId' THEN
    IF held.pending->>'commandDigest' IS DISTINCT FROM denial->>'commandDigest' THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE='23505';
    END IF;
    RETURN jsonb_build_object('state','pending','denial',held.pending);
  END IF;
  IF NOT held.is_open OR held.restore_required OR held.pending IS NOT NULL
      OR held.watermark IS DISTINCT FROM expected_watermark OR held.head IS DISTINCT FROM expected_head THEN
    RAISE EXCEPTION 'recovery_required' USING ERRCODE='40001';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain),0));
  SELECT p.denial INTO projected FROM v2.brain_registry_denials p WHERE p.command_id=denial->>'commandId';
  IF FOUND THEN
    IF projected->>'commandDigest' IS DISTINCT FROM denial->>'commandDigest' THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE='23505';
    END IF;
    RETURN jsonb_build_object('state','replayed','denial',projected);
  END IF;
  IF v2.brain_registry_identity_taken(denial->>'eventId',env,caller,denial->>'commandId',denial->>'idempotencyKey') THEN
    RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE='23505';
  END IF;
  IF EXISTS (SELECT 1 FROM v2.brain_registry_denials p WHERE p.kind='revoke_brain_route_generation'
      AND (p.environment_id,p.caller_scope_id,p.brain_scope_id,p.brain_id,p.generation)=(env,caller,brain_scope,brain,gen)) THEN
    RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE='40001';
  END IF;
  SELECT route.status INTO route_status FROM v2.brain_route_generations route
    WHERE (route.environment_id,route.caller_scope_id,route.brain_scope_id,route.brain_id,route.generation)=
      (env,caller,brain_scope,brain,gen) FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE='40001'; END IF;
  -- S-03: a baseline imports a revoke the 0033 path already committed, proven by its own route_revoked event.
  IF is_baseline THEN
    IF route_status<>'revoked' OR NOT EXISTS (SELECT 1 FROM v2.brain_provider_events e WHERE e.event_type='route_revoked'
        AND (e.environment_id,e.caller_scope_id,e.brain_scope_id,e.brain_id,e.generation)=(env,caller,brain_scope,brain,gen)) THEN
      RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE='40001';
    END IF;
  ELSIF route_status IS DISTINCT FROM denial->>'expectedStatus' THEN
    RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE='40001';
  END IF;
  final := denial || jsonb_build_object('affectedCredentials',
    v2.brain_route_revocation_cohort(env,caller,brain_scope,brain,gen));
  IF v2.brain_registry_recovery_denial_valid(final) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE='42501';
  END IF;
  computed_target_digest := encode(sha256(convert_to(v2.brain_registry_canonical_json(jsonb_build_object(
    'kind',denial->>'kind','environmentId',env,'callerScopeId',caller,'brainScopeId',brain_scope,'brainId',brain,
    'generation',gen,'expectedStatus',denial->>'expectedStatus'
  )),'UTF8')),'hex');
  INSERT INTO v2.brain_registry_recovery_receipts
    (command_id,command_digest,kind,target_digest,environment_id,caller_scope_id,
      requester_actor_id,requester_principal_id,denial)
  VALUES (denial->>'commandId',denial->>'commandDigest',denial->>'kind',computed_target_digest,env,caller,
    denial#>>'{requester,actorId}',denial#>>'{requester,principalId}',final)
  ON CONFLICT (command_id) DO NOTHING;
  IF NOT EXISTS (SELECT 1 FROM v2.brain_registry_recovery_receipts receipt WHERE
    (receipt.command_id,receipt.command_digest,receipt.kind,receipt.target_digest,receipt.environment_id,
      receipt.caller_scope_id,receipt.requester_actor_id,receipt.requester_principal_id,receipt.denial)=
    (denial->>'commandId',denial->>'commandDigest',denial->>'kind',computed_target_digest,env,caller,
      denial#>>'{requester,actorId}',denial#>>'{requester,principalId}',final)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_receipt_conflict' USING ERRCODE='23505';
  END IF;
  PERFORM v2.brain_registry_open_pending(final);
  RETURN jsonb_build_object('state','pending','denial',final);
END
$$;
ALTER FUNCTION v2.authorize_brain_route_recovery(jsonb,bigint,text) OWNER TO v2_registry_controller;
REVOKE ALL ON FUNCTION v2.authorize_brain_route_recovery(jsonb,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.authorize_brain_route_recovery(jsonb,bigint,text) TO v2_registry_route_writer;

CREATE FUNCTION v2.authorize_brain_credential_recovery(denial jsonb, expected_watermark bigint, expected_head text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
#variable_conflict use_variable
DECLARE held v2.recovery_gate%ROWTYPE; held_credential v2.brain_principal_credentials%ROWTYPE; projected jsonb; computed_target_digest text;
  env text := denial->>'environmentId'; caller text := denial->>'callerScopeId';
  brain_scope text := denial->>'brainScopeId'; brain text := denial->>'brainId';
  gen bigint; principal text := denial->>'principalId';
  expected_epoch bigint; is_baseline boolean := denial ? 'baseline';
BEGIN
  denial := v2.brain_registry_writer_body(denial);
  IF denial->>'kind' IS DISTINCT FROM 'revoke_brain_principal_credential'
      OR v2.brain_registry_recovery_denial_valid(denial) IS NOT TRUE
      OR (denial#>>'{requester,actorId}',denial#>>'{requester,principalId}') IS DISTINCT FROM
         (v2.setting('actor'),v2.setting('principal')) THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE='42501';
  END IF;
  expected_epoch := (denial->>'expectedEpoch')::bigint;
  gen := (denial->>'generation')::bigint;
  SELECT * INTO held FROM v2.brain_registry_lock_gate();
  IF v2.brain_registry_writer_identity(env,caller,brain_scope,brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE='42501';
  END IF;
  IF NOT held.is_open AND NOT held.restore_required AND held.pending->>'commandId' = denial->>'commandId' THEN
    IF held.pending->>'commandDigest' IS DISTINCT FROM denial->>'commandDigest' THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE='23505';
    END IF;
    RETURN jsonb_build_object('state','pending','denial',held.pending);
  END IF;
  IF NOT held.is_open OR held.restore_required OR held.pending IS NOT NULL
      OR held.watermark IS DISTINCT FROM expected_watermark OR held.head IS DISTINCT FROM expected_head THEN
    RAISE EXCEPTION 'recovery_required' USING ERRCODE='40001';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain),0));
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain,principal),0));
  SELECT p.denial INTO projected FROM v2.brain_registry_denials p WHERE p.command_id=denial->>'commandId';
  IF FOUND THEN
    IF projected->>'commandDigest' IS DISTINCT FROM denial->>'commandDigest' THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE='23505';
    END IF;
    RETURN jsonb_build_object('state','replayed','denial',projected);
  END IF;
  IF v2.brain_registry_identity_taken(denial->>'eventId',env,caller,denial->>'commandId',denial->>'idempotencyKey') THEN
    RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE='23505';
  END IF;
  IF EXISTS (SELECT 1 FROM v2.brain_registry_denials p WHERE p.kind='revoke_brain_principal_credential'
      AND (p.environment_id,p.caller_scope_id,p.brain_scope_id,p.brain_id,p.generation,p.principal_id,p.expected_epoch)=
        (env,caller,brain_scope,brain,gen,principal,expected_epoch)) THEN
    RAISE EXCEPTION 'brain_credential_revoke_conflict' USING ERRCODE='40001';
  END IF;
  SELECT credential.* INTO held_credential FROM v2.brain_principal_credentials credential
    WHERE (credential.environment_id,credential.caller_scope_id,credential.brain_scope_id,credential.brain_id,
      credential.generation,credential.principal_id,credential.actor_id,credential.credential_epoch,
      credential.grant_id,credential.grant_revision,credential.grant_epoch)=
      (env,caller,brain_scope,brain,gen,principal,denial->>'actorId',expected_epoch,denial#>>'{grant,grantId}',
      (denial#>>'{grant,revision}')::bigint,(denial#>>'{grant,revokeEpoch}')::bigint)
    FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'brain_credential_revoke_conflict' USING ERRCODE='40001'; END IF;
  IF is_baseline THEN
    -- S-03: the 0033 revoke already wrote marker e+1 and its credential_revoke_requested event.
    IF NOT v2.brain_registry_credential_closed(held_credential) OR NOT v2.brain_registry_marker_matches(denial,true) THEN
      RAISE EXCEPTION 'brain_credential_revoke_conflict' USING ERRCODE='40001';
    END IF;
  ELSIF held_credential.status<>'active' THEN
    RAISE EXCEPTION 'brain_credential_revoke_conflict' USING ERRCODE='40001';
  END IF;
  computed_target_digest := encode(sha256(convert_to(v2.brain_registry_canonical_json(jsonb_build_object(
    'kind',denial->>'kind','environmentId',env,'callerScopeId',caller,'brainScopeId',brain_scope,'brainId',brain,
    'generation',gen,'principalId',principal,'actorId',denial->>'actorId','expectedEpoch',expected_epoch,
    'markerEpoch',(denial->>'markerEpoch')::bigint,'grant',denial->'grant'
  )),'UTF8')),'hex');
  INSERT INTO v2.brain_registry_recovery_receipts
    (command_id,command_digest,kind,target_digest,environment_id,caller_scope_id,
      requester_actor_id,requester_principal_id,denial)
  VALUES (denial->>'commandId',denial->>'commandDigest',denial->>'kind',computed_target_digest,env,caller,
    denial#>>'{requester,actorId}',denial#>>'{requester,principalId}',denial)
  ON CONFLICT (command_id) DO NOTHING;
  IF NOT EXISTS (SELECT 1 FROM v2.brain_registry_recovery_receipts receipt WHERE
    (receipt.command_id,receipt.command_digest,receipt.kind,receipt.target_digest,receipt.environment_id,
      receipt.caller_scope_id,receipt.requester_actor_id,receipt.requester_principal_id,receipt.denial)=
    (denial->>'commandId',denial->>'commandDigest',denial->>'kind',computed_target_digest,env,caller,
      denial#>>'{requester,actorId}',denial#>>'{requester,principalId}',denial)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_receipt_conflict' USING ERRCODE='23505';
  END IF;
  PERFORM v2.brain_registry_open_pending(denial);
  RETURN jsonb_build_object('state','pending','denial',denial);
END
$$;
ALTER FUNCTION v2.authorize_brain_credential_recovery(jsonb,bigint,text) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.authorize_brain_credential_recovery(jsonb,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.authorize_brain_credential_recovery(jsonb,bigint,text) TO v2_registry_credential_writer;

-- A pending retry is authorized only by the receipt for the exact kind, command and complete signed target.
CREATE OR REPLACE FUNCTION v2.has_pending_revocation_receipt() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.recovery_gate r JOIN v2.policy_decisions d
    ON d.command_id=r.pending->>'commandId' AND d.scope_id=v2.json_scope(r.pending->'scope')
      AND d.grant_id=r.pending->>'targetId'
    WHERE r.singleton AND NOT r.is_open AND r.pending->>'kind'='revoke_grant'
      AND d.operation='grant.revoke' AND d.outcome='allow' AND d.binding_kind='policy_mutation')
  OR EXISTS (SELECT 1 FROM v2.recovery_gate r JOIN v2.brain_registry_recovery_receipts receipt
    ON receipt.command_id=r.pending->>'commandId'
      AND receipt.command_digest=r.pending->>'commandDigest'
      AND receipt.kind=r.pending->>'kind'
      AND receipt.environment_id=r.pending->>'environmentId'
      AND receipt.caller_scope_id=r.pending->>'callerScopeId'
      AND receipt.requester_actor_id=r.pending#>>'{requester,actorId}'
      AND receipt.requester_principal_id=r.pending#>>'{requester,principalId}'
      AND receipt.target_digest=CASE r.pending->>'kind'
        WHEN 'revoke_brain_route_generation' THEN encode(sha256(convert_to(
          v2.brain_registry_canonical_json(jsonb_build_object(
            'kind',r.pending->>'kind','environmentId',r.pending->>'environmentId',
            'callerScopeId',r.pending->>'callerScopeId','brainScopeId',r.pending->>'brainScopeId',
            'brainId',r.pending->>'brainId','generation',(r.pending->>'generation')::bigint,
            'expectedStatus',r.pending->>'expectedStatus')), 'UTF8')), 'hex')
        WHEN 'revoke_brain_principal_credential' THEN encode(sha256(convert_to(
          v2.brain_registry_canonical_json(jsonb_build_object(
            'kind',r.pending->>'kind','environmentId',r.pending->>'environmentId',
            'callerScopeId',r.pending->>'callerScopeId','brainScopeId',r.pending->>'brainScopeId',
            'brainId',r.pending->>'brainId','generation',(r.pending->>'generation')::bigint,
            'principalId',r.pending->>'principalId','actorId',r.pending->>'actorId',
            'expectedEpoch',(r.pending->>'expectedEpoch')::bigint,
            'markerEpoch',(r.pending->>'markerEpoch')::bigint,'grant',r.pending->'grant')), 'UTF8')), 'hex')
      END
      AND receipt.denial=r.pending
    WHERE r.singleton AND NOT r.is_open
      AND r.pending->>'kind' IN ('revoke_brain_route_generation','revoke_brain_principal_credential'))
$$;
ALTER FUNCTION v2.has_pending_revocation_receipt() OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.has_pending_revocation_receipt() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.has_pending_revocation_receipt() TO v2_recovery;

CREATE POLICY brain_registry_denial_route_internal ON v2.brain_registry_denials
  FOR SELECT TO v2_registry_controller USING (kind='revoke_brain_route_generation');
CREATE POLICY brain_registry_denial_credential_internal ON v2.brain_registry_denials
  FOR SELECT TO v2_credential_provisioner USING (kind='revoke_brain_principal_credential');
CREATE POLICY brain_registry_denial_policy_proof ON v2.brain_registry_denials
  FOR SELECT TO v2_policy USING (true);
GRANT SELECT (sequence,entry_hash,command_id,command_digest,kind,denial,environment_id,caller_scope_id,
  brain_scope_id,brain_id,generation,principal_id,expected_epoch)
  ON v2.brain_registry_denials TO v2_registry_controller, v2_credential_provisioner;
GRANT SELECT (kind,denial,replay_outcome) ON v2.brain_registry_denials TO v2_policy;

-- Replay is idempotent and total over restored snapshots (S-02): a target absent from the snapshot stays a
-- tuple tombstone ('orphaned'), a live target in any non-revoked state is forced to revoked (expectedStatus is
-- only the live CAS), and every signed cohort mapping the snapshot lacks is recorded as an owed native revoke.
CREATE FUNCTION v2.replay_brain_route_denial(
  denial_sequence bigint, denial_hash text, denial jsonb
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE route_status text; restoring boolean; member boolean; outcome text := 'applied';
  env text := denial->>'environmentId'; caller text := denial->>'callerScopeId';
  brain_scope text := denial->>'brainScopeId'; brain text := denial->>'brainId'; gen bigint := (denial->>'generation')::bigint;
BEGIN
  IF denial->>'kind'<>'revoke_brain_route_generation'
      OR v2.brain_registry_recovery_denial_valid(denial) IS NOT TRUE
      OR jsonb_typeof(denial->'affectedCredentials') IS DISTINCT FROM 'array'
      OR NOT EXISTS (SELECT 1 FROM v2.brain_registry_denials projected
        WHERE (projected.sequence,projected.entry_hash,projected.denial)=(denial_sequence,denial_hash,$3)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_projection_mismatch' USING ERRCODE='23514';
  END IF;
  restoring := v2.brain_registry_restoring();
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain),0));
  SELECT route.status INTO route_status FROM v2.brain_route_generations route
    WHERE (route.environment_id,route.caller_scope_id,route.brain_scope_id,route.brain_id,route.generation)=
      (env,caller,brain_scope,brain,gen) FOR UPDATE;
  IF NOT FOUND THEN
    IF NOT restoring THEN RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE='40001'; END IF;
    outcome := 'orphaned';
  ELSE
    IF route_status<>'revoked' THEN
      IF NOT restoring AND route_status IS DISTINCT FROM denial->>'expectedStatus' THEN
        RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE='40001';
      END IF;
      UPDATE v2.brain_route_generations SET status='revoked',revoked_at=clock_timestamp()
      WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation)=(env,caller,brain_scope,brain,gen);
    ELSIF NOT restoring AND NOT denial ? 'baseline' THEN
      RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE='40001';
    END IF;
    PERFORM v2.brain_route_close_credentials(env,caller,brain_scope,brain,gen);
  END IF;
  PERFORM v2.brain_registry_record_native_revocations(denial_sequence,denial,denial->'affectedCredentials');
  IF outcome='applied' THEN
    -- The requester may postdate an older snapshot; the signed projection keeps the requester either way.
    member := v2.brain_registry_member_exists(caller,denial#>>'{requester,principalId}',denial#>>'{requester,actorId}');
    INSERT INTO v2.brain_provider_events
      (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
        generation,principal_id,actor_id,reason,correlation_id)
    VALUES ((denial->>'eventId')::uuid,denial->>'commandId',denial->>'commandDigest','route_revoked',env,caller,
      brain_scope,brain,gen,CASE WHEN member THEN denial#>>'{requester,principalId}' END,
      CASE WHEN member THEN denial#>>'{requester,actorId}' END,denial->>'reason',denial->>'correlationId')
    ON CONFLICT DO NOTHING;
    IF NOT member THEN outcome := 'applied_requester_absent'; END IF;
    IF NOT v2.brain_registry_route_event_matches(denial,outcome) THEN
      RAISE EXCEPTION 'brain_registry_recovery_audit_mismatch' USING ERRCODE='23505';
    END IF;
  END IF;
  RETURN outcome;
END
$$;

CREATE FUNCTION v2.replay_brain_credential_denial(
  denial_sequence bigint, denial_hash text, denial jsonb
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE held v2.brain_principal_credentials%ROWTYPE; marker_epoch bigint := (denial->>'markerEpoch')::bigint;
  restoring boolean; is_baseline boolean := denial ? 'baseline';
BEGIN
  IF denial->>'kind'<>'revoke_brain_principal_credential'
      OR v2.brain_registry_recovery_denial_valid(denial) IS NOT TRUE
      OR NOT EXISTS (SELECT 1 FROM v2.brain_registry_denials projected
        WHERE (projected.sequence,projected.entry_hash,projected.denial)=(denial_sequence,denial_hash,$3)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_projection_mismatch' USING ERRCODE='23514';
  END IF;
  restoring := v2.brain_registry_restoring();
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',denial->>'environmentId',
    denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId'),0));
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',denial->>'environmentId',
    denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',denial->>'principalId'),0));
  SELECT * INTO held FROM v2.brain_principal_credentials credential
    WHERE (credential.environment_id,credential.caller_scope_id,credential.brain_scope_id,credential.brain_id,
      credential.generation,credential.principal_id,credential.actor_id,credential.credential_epoch,
      credential.grant_id,credential.grant_revision,credential.grant_epoch)=
      (denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
      (denial->>'generation')::bigint,denial->>'principalId',denial->>'actorId',
      (denial->>'expectedEpoch')::bigint,denial#>>'{grant,grantId}',
      (denial#>>'{grant,revision}')::bigint,(denial#>>'{grant,revokeEpoch}')::bigint) FOR UPDATE;
  IF NOT FOUND THEN
    IF NOT restoring THEN RAISE EXCEPTION 'brain_credential_revoke_conflict' USING ERRCODE='40001'; END IF;
    -- The mapping postdates the snapshot: the tuple tombstone blocks its epochs and the native revoke stays owed.
    INSERT INTO v2.brain_registry_native_revocations
      (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,actor_id,credential_epoch,
        grant_id,grant_revision,grant_epoch,sequence)
    VALUES (denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
      (denial->>'generation')::bigint,denial->>'principalId',denial->>'actorId',(denial->>'expectedEpoch')::bigint,
      denial#>>'{grant,grantId}',(denial#>>'{grant,revision}')::bigint,(denial#>>'{grant,revokeEpoch}')::bigint,
      denial_sequence)
    ON CONFLICT DO NOTHING;
    RETURN 'orphaned';
  END IF;
  IF held.status='active' THEN
    UPDATE v2.brain_principal_credentials SET status='revocation_pending',revoked_at=clock_timestamp()
    WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,credential_epoch)=
      (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,
        held.principal_id,held.credential_epoch);
  ELSIF NOT restoring AND NOT is_baseline THEN
    RAISE EXCEPTION 'brain_credential_revoke_conflict' USING ERRCODE='40001';
  END IF;
  INSERT INTO v2.brain_principal_credentials
    (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance,principal_id,actor_id,
      credential_epoch,grant_id,grant_revision,grant_epoch,status,effective_at,revoked_at,
      provision_command_id,provision_command_digest)
  VALUES (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,
    held.provider_instance,held.principal_id,held.actor_id,marker_epoch,held.grant_id,held.grant_revision,
    held.grant_epoch,'revoked',clock_timestamp(),clock_timestamp(),denial->>'commandId',denial->>'commandDigest')
  ON CONFLICT DO NOTHING;
  IF NOT v2.brain_registry_marker_matches(denial,false) THEN
    RAISE EXCEPTION 'brain_registry_recovery_marker_mismatch' USING ERRCODE='23505';
  END IF;
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,credential_epoch,principal_id,actor_id,reason,correlation_id,grant_id,grant_revision,grant_epoch)
  VALUES ((denial->>'eventId')::uuid,denial->>'commandId',denial->>'commandDigest','credential_revoke_requested',
    held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,marker_epoch,
    held.principal_id,held.actor_id,denial->>'reason',denial->>'correlationId',held.grant_id,
    held.grant_revision,held.grant_epoch) ON CONFLICT DO NOTHING;
  IF NOT EXISTS (SELECT 1 FROM v2.brain_provider_events event WHERE
    (event.event_id,event.idempotency_key,event.command_digest,event.event_type,event.environment_id,
      event.caller_scope_id,event.brain_scope_id,event.brain_id,event.generation,event.credential_epoch,
      event.principal_id,event.actor_id,event.reason,event.correlation_id,event.grant_id,event.grant_revision,event.grant_epoch)=
    ((denial->>'eventId')::uuid,denial->>'commandId',denial->>'commandDigest','credential_revoke_requested',
      held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,marker_epoch,
      held.principal_id,held.actor_id,denial->>'reason',denial->>'correlationId',held.grant_id,
      held.grant_revision,held.grant_epoch)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_audit_mismatch' USING ERRCODE='23505';
  END IF;
  RETURN 'applied';
END
$$;
ALTER FUNCTION v2.replay_brain_credential_denial(bigint,text,jsonb) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.replay_brain_credential_denial(bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.replay_brain_credential_denial(bigint,text,jsonb) TO v2_recovery;

-- The route_revoked event of a signed denial, with the requester subject or (requester absent from the
-- restored snapshot) no subject; the signed projection always carries the requester.
CREATE FUNCTION v2.brain_registry_route_event_matches(entry_body jsonb, outcome text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.brain_provider_events event WHERE
    (event.event_id,event.idempotency_key,event.command_digest,event.event_type,event.environment_id,
      event.caller_scope_id,event.brain_scope_id,event.brain_id,event.generation,event.reason,event.correlation_id)=
    ((entry_body->>'eventId')::uuid,entry_body->>'commandId',entry_body->>'commandDigest','route_revoked',
      entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',entry_body->>'brainId',
      (entry_body->>'generation')::bigint,entry_body->>'reason',entry_body->>'correlationId')
    AND CASE outcome
      WHEN 'applied' THEN (event.principal_id,event.actor_id)=(entry_body#>>'{requester,principalId}',entry_body#>>'{requester,actorId}')
      WHEN 'applied_requester_absent' THEN event.principal_id IS NULL AND event.actor_id IS NULL
      ELSE false END)
$$;
ALTER FUNCTION v2.brain_registry_route_event_matches(jsonb,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_route_event_matches(jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_route_event_matches(jsonb,text) TO v2_registry_controller;
ALTER FUNCTION v2.replay_brain_route_denial(bigint,text,jsonb) OWNER TO v2_registry_controller;
REVOKE ALL ON FUNCTION v2.replay_brain_route_denial(bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.replay_brain_route_denial(bigint,text,jsonb) TO v2_recovery;

-- Reconciliation proves every signed registry denial, including entries already below the restored watermark.
CREATE FUNCTION v2.brain_registry_denial_effective(entry_body jsonb) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  WITH projected AS (SELECT p.replay_outcome FROM v2.brain_registry_denials p WHERE p.denial=entry_body)
  SELECT v2.brain_registry_recovery_denial_valid(entry_body)
    AND EXISTS (SELECT 1 FROM projected)
    AND CASE entry_body->>'kind'
      WHEN 'revoke_brain_route_generation' THEN
        jsonb_typeof(entry_body->'affectedCredentials')='array'
        -- every signed cohort mapping is either closed in the DB or recorded as an owed native revoke
        AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(entry_body->'affectedCredentials') item WHERE
          NOT EXISTS (SELECT 1 FROM v2.brain_principal_credentials c WHERE
            (c.environment_id,c.caller_scope_id,c.brain_scope_id,c.brain_id,c.generation,c.principal_id,
              c.credential_epoch,c.actor_id,c.grant_id,c.grant_revision,c.grant_epoch)=
            (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
              entry_body->>'brainId',(entry_body->>'generation')::bigint,item->>'principalId',
              (item->>'credentialEpoch')::bigint,item->>'actorId',item->>'grantId',
              (item->>'grantRevision')::bigint,(item->>'grantEpoch')::bigint) AND v2.brain_registry_credential_closed(c))
          AND NOT EXISTS (SELECT 1 FROM v2.brain_registry_native_revocations n WHERE
            (n.environment_id,n.caller_scope_id,n.brain_scope_id,n.brain_id,n.generation,n.principal_id,
              n.credential_epoch,n.actor_id,n.grant_id,n.grant_revision,n.grant_epoch)=
            (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
              entry_body->>'brainId',(entry_body->>'generation')::bigint,item->>'principalId',
              (item->>'credentialEpoch')::bigint,item->>'actorId',item->>'grantId',
              (item->>'grantRevision')::bigint,(item->>'grantEpoch')::bigint)))
        AND CASE (SELECT replay_outcome FROM projected)
          WHEN 'orphaned' THEN NOT EXISTS (SELECT 1 FROM v2.brain_route_generations route WHERE
            (route.environment_id,route.caller_scope_id,route.brain_scope_id,route.brain_id,route.generation)=
            (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
              entry_body->>'brainId',(entry_body->>'generation')::bigint))
          ELSE EXISTS (SELECT 1 FROM v2.brain_route_generations route WHERE
            (route.environment_id,route.caller_scope_id,route.brain_scope_id,route.brain_id,route.generation,route.status)=
            (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
              entry_body->>'brainId',(entry_body->>'generation')::bigint,'revoked'))
            AND NOT EXISTS (SELECT 1 FROM v2.brain_principal_credentials credential WHERE
              (credential.environment_id,credential.caller_scope_id,credential.brain_scope_id,credential.brain_id,
                credential.generation,credential.status)=
              (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
                entry_body->>'brainId',(entry_body->>'generation')::bigint,'active'))
            AND v2.brain_registry_route_event_matches(entry_body,(SELECT replay_outcome FROM projected))
        END
      WHEN 'revoke_brain_principal_credential' THEN
        CASE (SELECT replay_outcome FROM projected)
          WHEN 'orphaned' THEN
            NOT EXISTS (SELECT 1 FROM v2.brain_principal_credentials held WHERE
              (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,
                held.principal_id,held.credential_epoch)=
              (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
                entry_body->>'brainId',(entry_body->>'generation')::bigint,entry_body->>'principalId',
                (entry_body->>'expectedEpoch')::bigint))
            AND EXISTS (SELECT 1 FROM v2.brain_registry_native_revocations n WHERE
              (n.environment_id,n.caller_scope_id,n.brain_scope_id,n.brain_id,n.generation,n.principal_id,
                n.credential_epoch,n.actor_id,n.grant_id,n.grant_revision,n.grant_epoch)=
              (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
                entry_body->>'brainId',(entry_body->>'generation')::bigint,entry_body->>'principalId',
                (entry_body->>'expectedEpoch')::bigint,entry_body->>'actorId',entry_body#>>'{grant,grantId}',
                (entry_body#>>'{grant,revision}')::bigint,(entry_body#>>'{grant,revokeEpoch}')::bigint))
          ELSE
        EXISTS (SELECT 1 FROM v2.brain_principal_credentials held WHERE
          (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,
            held.principal_id,held.actor_id,held.credential_epoch,held.grant_id,held.grant_revision,held.grant_epoch)=
          (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
            entry_body->>'brainId',(entry_body->>'generation')::bigint,entry_body->>'principalId',
            entry_body->>'actorId',(entry_body->>'expectedEpoch')::bigint,entry_body#>>'{grant,grantId}',
            (entry_body#>>'{grant,revision}')::bigint,(entry_body#>>'{grant,revokeEpoch}')::bigint)
          AND v2.brain_registry_credential_closed(held))
        AND v2.brain_registry_marker_matches(entry_body,false)
        AND EXISTS (SELECT 1 FROM v2.brain_provider_events event WHERE
          (event.event_id,event.idempotency_key,event.command_digest,event.event_type,event.environment_id,
            event.caller_scope_id,event.brain_scope_id,event.brain_id,event.generation,event.credential_epoch,
            event.principal_id,event.actor_id,event.reason,event.correlation_id,event.grant_id,event.grant_revision,
            event.grant_epoch)=
          ((entry_body->>'eventId')::uuid,entry_body->>'commandId',entry_body->>'commandDigest',
            'credential_revoke_requested',entry_body->>'environmentId',entry_body->>'callerScopeId',
            entry_body->>'brainScopeId',entry_body->>'brainId',(entry_body->>'generation')::bigint,
            (entry_body->>'markerEpoch')::bigint,entry_body->>'principalId',entry_body->>'actorId',
            entry_body->>'reason',entry_body->>'correlationId',entry_body#>>'{grant,grantId}',
            (entry_body#>>'{grant,revision}')::bigint,(entry_body#>>'{grant,revokeEpoch}')::bigint))
        END
      ELSE false
    END
$$;
ALTER FUNCTION v2.brain_registry_denial_effective(jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_denial_effective(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_denial_effective(jsonb) TO v2_recovery;

CREATE FUNCTION v2.replay_brain_registry_denial(
  denial_sequence bigint, denial_hash text, denial jsonb
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE outcome text;
BEGIN
  IF v2.brain_registry_recovery_denial_valid(denial) IS NOT TRUE
      OR EXISTS (SELECT 1 FROM v2.recovery_gate WHERE singleton AND is_open)
      OR NOT EXISTS (SELECT 1 FROM v2.denials projected WHERE
        (projected.sequence,projected.command_id,projected.scope_id,projected.kind,
          projected.target_id,projected.entry_hash)=
        (denial_sequence,$3->>'commandId',$3->>'callerScopeId',$3->>'kind',
          $3->>'targetId',denial_hash) AND projected.brain_id IS NULL) THEN
    RAISE EXCEPTION 'brain_registry_recovery_projection_mismatch' USING ERRCODE='23514';
  END IF;
  -- S-05: outside a restore, only the exact pending command that carries its writer receipt can be replayed.
  IF NOT EXISTS (SELECT 1 FROM v2.recovery_gate WHERE singleton AND restore_required)
      AND (v2.has_pending_revocation_receipt() IS NOT TRUE OR NOT EXISTS (SELECT 1 FROM v2.recovery_gate g
        WHERE g.singleton AND g.pending=$3)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_receipt_required' USING ERRCODE='42501';
  END IF;
  INSERT INTO v2.brain_registry_denials
    (sequence,entry_hash,command_id,command_digest,kind,environment_id,caller_scope_id,brain_scope_id,
      brain_id,generation,expected_status,principal_id,actor_id,expected_epoch,marker_epoch,event_id,
      idempotency_key,requester_actor_id,requester_principal_id,correlation_id,reason,
      grant_id,grant_revision,grant_epoch,baseline,denial)
  VALUES (denial_sequence,denial_hash,denial->>'commandId',denial->>'commandDigest',denial->>'kind',
    denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
    (denial->>'generation')::bigint,denial->>'expectedStatus',denial->>'principalId',denial->>'actorId',
    (denial->>'expectedEpoch')::bigint,(denial->>'markerEpoch')::bigint,(denial->>'eventId')::uuid,
    denial->>'idempotencyKey',denial#>>'{requester,actorId}',denial#>>'{requester,principalId}',
    denial->>'correlationId',denial->>'reason',denial#>>'{grant,grantId}',
    (denial#>>'{grant,revision}')::bigint,(denial#>>'{grant,revokeEpoch}')::bigint,denial ? 'baseline',denial);
  IF denial->>'kind'='revoke_brain_route_generation' THEN
    outcome := v2.replay_brain_route_denial(denial_sequence,denial_hash,denial);
  ELSE
    outcome := v2.replay_brain_credential_denial(denial_sequence,denial_hash,denial);
  END IF;
  IF outcome<>'applied' THEN
    UPDATE v2.brain_registry_denials SET replay_outcome=outcome WHERE sequence=denial_sequence;
  END IF;
END
$$;
ALTER FUNCTION v2.replay_brain_registry_denial(bigint,text,jsonb) OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.replay_brain_registry_denial(bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.replay_brain_registry_denial(bigint,text,jsonb) TO v2_recovery;

-- Projection rows are permanent tuple tombstones. Each trigger is bound to one
-- concrete row type so PostgreSQL never resolves fields from the other table.
CREATE FUNCTION v2.guard_brain_route_tombstone() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF NEW.status<>'revoked'
      AND EXISTS (SELECT 1 FROM v2.brain_registry_denials denied WHERE
        denied.kind='revoke_brain_route_generation'
        AND (denied.environment_id,denied.caller_scope_id,denied.brain_scope_id,denied.brain_id,denied.generation)=
          (NEW.environment_id,NEW.caller_scope_id,NEW.brain_scope_id,NEW.brain_id,NEW.generation)) THEN
    RAISE EXCEPTION 'brain_registry_generation_tombstoned' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION v2.guard_brain_route_tombstone() OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.guard_brain_route_tombstone() FROM PUBLIC;

CREATE FUNCTION v2.guard_brain_credential_tombstone() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM v2.brain_registry_denials denied WHERE
        denied.kind='revoke_brain_principal_credential'
        AND (denied.environment_id,denied.caller_scope_id,denied.brain_scope_id,denied.brain_id,denied.generation,
          denied.principal_id)=(NEW.environment_id,NEW.caller_scope_id,NEW.brain_scope_id,NEW.brain_id,
          NEW.generation,NEW.principal_id)
        AND ((NEW.credential_epoch=denied.expected_epoch AND NEW.status='active')
          OR (NEW.credential_epoch=denied.marker_epoch AND NEW.status<>'revoked'))) THEN
    RAISE EXCEPTION 'brain_registry_credential_tombstoned' USING ERRCODE='42501';
  END IF;
  IF NEW.status='active' AND EXISTS (SELECT 1 FROM v2.brain_registry_native_revocations owed WHERE
      (owed.environment_id,owed.caller_scope_id,owed.brain_scope_id,owed.brain_id,owed.principal_id)=
      (NEW.environment_id,NEW.caller_scope_id,NEW.brain_scope_id,NEW.brain_id,NEW.principal_id)) THEN
    RAISE EXCEPTION 'brain_registry_native_revocation_pending' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION v2.guard_brain_credential_tombstone() OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.guard_brain_credential_tombstone() FROM PUBLIC;
CREATE TRIGGER guard_brain_route_tombstone BEFORE INSERT OR UPDATE ON v2.brain_route_generations
  FOR EACH ROW EXECUTE FUNCTION v2.guard_brain_route_tombstone();
CREATE TRIGGER guard_brain_credential_tombstone BEFORE INSERT OR UPDATE ON v2.brain_principal_credentials
  FOR EACH ROW EXECUTE FUNCTION v2.guard_brain_credential_tombstone();

ALTER POLICY brain_event_audit_read ON v2.brain_provider_events USING (
  v2.brain_registry_gate_open()
  AND environment_id = v2.setting('environment') AND caller_scope_id = v2.selected_scope()
  AND v2.binding('goal_read')
);

ALTER TABLE v2.brain_provider_events ADD COLUMN registry_incarnation v2.counter;
ALTER TABLE v2.brain_provider_events ADD CONSTRAINT brain_ticket_registry_incarnation CHECK (
  (event_type IN ('ticket_issued','ticket_consumed') AND registry_incarnation IS NOT NULL)
  OR (event_type NOT IN ('ticket_issued','ticket_consumed') AND registry_incarnation IS NULL)
) NOT VALID;

CREATE FUNCTION v2.brain_registry_current_incarnation() RETURNS bigint
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT CASE WHEN is_open AND NOT restore_required THEN registry_incarnation END
  FROM v2.recovery_gate WHERE singleton FOR SHARE
$$;
ALTER FUNCTION v2.brain_registry_current_incarnation() OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.brain_registry_current_incarnation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_current_incarnation()
  TO v2_policy,v2_registry_controller,v2_credential_provisioner,v2_app;

CREATE FUNCTION v2.bind_brain_ticket_incarnation() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE current_incarnation bigint; issued_incarnation bigint;
BEGIN
  IF NEW.event_type NOT IN ('ticket_issued','ticket_consumed') THEN RETURN NEW; END IF;
  current_incarnation := v2.brain_registry_current_incarnation();
  IF current_incarnation IS NULL THEN
    RAISE EXCEPTION 'brain_registry_recovery_required' USING ERRCODE='42501';
  END IF;
  IF NEW.event_type='ticket_consumed' THEN
    SELECT issued.registry_incarnation INTO issued_incarnation FROM v2.brain_provider_events issued
      WHERE issued.event_type='ticket_issued' AND issued.ticket_digest=NEW.ticket_digest;
    IF issued_incarnation IS DISTINCT FROM current_incarnation THEN
      RAISE EXCEPTION 'brain_ticket_incarnation_stale' USING ERRCODE='42501';
    END IF;
  END IF;
  NEW.registry_incarnation := current_incarnation;
  RETURN NEW;
END
$$;
ALTER FUNCTION v2.bind_brain_ticket_incarnation() OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.bind_brain_ticket_incarnation() FROM PUBLIC;
CREATE TRIGGER bind_brain_ticket_incarnation BEFORE INSERT ON v2.brain_provider_events
  FOR EACH ROW EXECUTE FUNCTION v2.bind_brain_ticket_incarnation();

-- Replayed issue/consume commands from a pre-restore incarnation are stale even before a new event insert.
CREATE OR REPLACE FUNCTION v2.brain_registry_replayed(
  command_key text, expected_digest text, expected_type text, target_environment text,
  caller_scope text, target_brain_scope text, target_brain text, target_generation bigint,
  target_epoch bigint DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE prior v2.brain_provider_events%ROWTYPE; current_incarnation bigint;
BEGIN
  IF EXISTS (SELECT 1 FROM v2.brain_registry_denials p WHERE
    (p.denial->>'environmentId',p.denial->>'callerScopeId')=(target_environment,caller_scope)
    AND command_key IN (p.denial->>'idempotencyKey',p.denial->>'commandId')) THEN
    RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE='23505';
  END IF;
  SELECT * INTO prior FROM v2.brain_provider_events
    WHERE (environment_id,caller_scope_id,idempotency_key)=(target_environment,caller_scope,command_key);
  IF NOT FOUND THEN RETURN false; END IF;
  IF (prior.command_digest,prior.event_type,prior.environment_id,prior.caller_scope_id,
      prior.brain_scope_id,prior.brain_id,prior.generation,prior.credential_epoch) IS DISTINCT FROM
     (expected_digest,expected_type,target_environment,caller_scope,
      target_brain_scope,target_brain,target_generation,target_epoch) THEN
    RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE='23505';
  END IF;
  IF expected_type IN ('ticket_issued','ticket_consumed') THEN
    current_incarnation := v2.brain_registry_current_incarnation();
    IF current_incarnation IS NULL OR prior.registry_incarnation IS DISTINCT FROM current_incarnation THEN
      RAISE EXCEPTION 'brain_ticket_incarnation_stale' USING ERRCODE='42501';
    END IF;
  END IF;
  RETURN true;
END
$$;
ALTER FUNCTION v2.brain_registry_replayed(text,text,text,text,text,text,text,bigint,bigint) OWNER TO v2_policy;

-- The 0033 mutation entry points can no longer commit a revocation outside Recovery.apply.
REVOKE EXECUTE ON FUNCTION v2.revoke_brain_route_generation(jsonb,text,jsonb)
  FROM PUBLIC,v2_registry_route_writer,v2_registry_credential_writer,v2_runtime_admin,v2_app,v2_policy,v2_provision,v2_recovery;
REVOKE EXECUTE ON FUNCTION v2.revoke_brain_principal_credential(jsonb,bigint,jsonb)
  FROM PUBLIC,v2_registry_route_writer,v2_registry_credential_writer,v2_runtime_admin,v2_app,v2_policy,v2_provision,v2_recovery;

-- Normal migration does not claim that a restore happened. The recovery/033
-- migrator establishes restore_required only after it verifies the pinned ledger.

REVOKE CREATE ON SCHEMA v2 FROM v2_policy,v2_recovery,v2_registry_controller,v2_credential_provisioner;
