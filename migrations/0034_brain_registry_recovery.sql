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
  denial jsonb NOT NULL,
  CONSTRAINT brain_registry_denial_command UNIQUE (environment_id, caller_scope_id, idempotency_key),
  CONSTRAINT brain_registry_denial_shape CHECK (
    (kind='revoke_brain_route_generation'
      AND expected_status IN ('staged','active','quiesced')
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
GRANT INSERT ON v2.brain_registry_recovery_receipts TO v2_registry_controller, v2_credential_provisioner;
GRANT SELECT (command_id,command_digest,kind,target_digest,environment_id,caller_scope_id,
  requester_actor_id,requester_principal_id,denial)
  ON v2.brain_registry_recovery_receipts TO v2_registry_controller, v2_credential_provisioner;
GRANT SELECT (command_id,command_digest,kind,target_digest,environment_id,caller_scope_id,
  requester_actor_id,requester_principal_id,denial)
  ON v2.brain_registry_recovery_receipts TO v2_policy;

CREATE FUNCTION v2.brain_registry_recovery_denial_valid(candidate jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT jsonb_typeof(candidate)='object'
    AND candidate->>'kind' IN ('revoke_brain_route_generation','revoke_brain_principal_credential')
    AND candidate->>'commandId' ~ '^[0-9a-f]{64}$'
    AND candidate->>'commandDigest' ~ '^[0-9a-f]{64}$'
    AND candidate->>'environmentId' ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
    AND candidate->>'brainId' ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
    AND candidate->>'idempotencyKey' ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
    AND candidate->>'correlationId' ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
    AND candidate->>'reason' ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
    AND candidate->>'eventId' ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    AND jsonb_typeof(candidate->'scope')='object'
    AND v2.json_scope(candidate->'scope')=candidate->>'callerScopeId'
    AND candidate->'requester'=jsonb_build_object(
      'actorId',candidate#>>'{requester,actorId}','principalId',candidate#>>'{requester,principalId}')
    AND jsonb_typeof(candidate->'generation')='number'
    AND (candidate->>'generation')::bigint > 0
    AND candidate->>'commandId'=encode(sha256(convert_to(v2.brain_registry_canonical_json(jsonb_build_object(
      'namespace','brain_registry_recovery','environmentId',candidate->>'environmentId',
      'callerScopeId',candidate->>'callerScopeId','idempotencyKey',candidate->>'idempotencyKey'
    )), 'UTF8')), 'hex')
    AND candidate->>'commandDigest'=encode(sha256(convert_to(
      v2.brain_registry_canonical_json(candidate-'commandDigest'), 'UTF8')), 'hex')
    AND (
      (candidate->>'kind'='revoke_brain_route_generation'
        AND candidate-ARRAY['kind','commandId','commandDigest','scope','targetId','environmentId','callerScopeId',
          'brainScopeId','brainId','generation','idempotencyKey','eventId','requester','correlationId','reason',
          'expectedStatus']='{}'::jsonb
        AND candidate->>'targetId'=candidate->>'brainId'
        AND candidate->>'expectedStatus' IN ('staged','active','quiesced'))
      OR
      (candidate->>'kind'='revoke_brain_principal_credential'
        AND candidate-ARRAY['kind','commandId','commandDigest','scope','targetId','environmentId','callerScopeId',
          'brainScopeId','brainId','generation','idempotencyKey','eventId','requester','correlationId','reason',
          'principalId','actorId','expectedEpoch','markerEpoch','grant']='{}'::jsonb
        AND candidate->>'targetId'=candidate->>'principalId'
        AND jsonb_typeof(candidate->'expectedEpoch')='number'
        AND jsonb_typeof(candidate->'markerEpoch')='number'
        AND (candidate->>'markerEpoch')::bigint=(candidate->>'expectedEpoch')::bigint+1
        AND candidate->'grant'=jsonb_build_object('grantId',candidate#>>'{grant,grantId}',
          'revision',(candidate#>>'{grant,revision}')::bigint,
          'revokeEpoch',(candidate#>>'{grant,revokeEpoch}')::bigint))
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

CREATE FUNCTION v2.authorize_brain_route_recovery(denial jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE computed_target_digest text; route_status text; replayed boolean;
BEGIN
  IF denial->>'kind'<>'revoke_brain_route_generation'
      OR v2.brain_registry_recovery_denial_valid(denial) IS NOT TRUE
      OR (denial#>>'{requester,actorId}',denial#>>'{requester,principalId}') IS DISTINCT FROM
         (v2.setting('actor'),v2.setting('principal'))
      OR v2.brain_registry_writer_authorized(denial->>'environmentId',denial->>'callerScopeId',
        denial->>'brainScopeId',denial->>'brainId') IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE='42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',denial->>'environmentId',
    denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId'),0));
  replayed := EXISTS (SELECT 1 FROM v2.brain_registry_denials projected
    WHERE projected.command_id=$1->>'commandId' AND projected.command_digest=$1->>'commandDigest'
      AND projected.kind=$1->>'kind' AND projected.denial=$1);
  SELECT route.status INTO route_status FROM v2.brain_route_generations route
    WHERE (route.environment_id,route.caller_scope_id,route.brain_scope_id,route.brain_id,route.generation)=
      (denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
        (denial->>'generation')::bigint) FOR UPDATE;
  IF NOT FOUND OR (replayed AND route_status<>'revoked')
      OR (NOT replayed AND route_status<>denial->>'expectedStatus') THEN
    RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE='40001';
  END IF;
  computed_target_digest := encode(sha256(convert_to(v2.brain_registry_canonical_json(jsonb_build_object(
    'kind',denial->>'kind','environmentId',denial->>'environmentId','callerScopeId',denial->>'callerScopeId',
    'brainScopeId',denial->>'brainScopeId','brainId',denial->>'brainId',
    'generation',(denial->>'generation')::bigint,'expectedStatus',denial->>'expectedStatus'
  )),'UTF8')),'hex');
  INSERT INTO v2.brain_registry_recovery_receipts
    (command_id,command_digest,kind,target_digest,environment_id,caller_scope_id,
      requester_actor_id,requester_principal_id,denial)
  VALUES (denial->>'commandId',denial->>'commandDigest',denial->>'kind',computed_target_digest,
    denial->>'environmentId',denial->>'callerScopeId',denial#>>'{requester,actorId}',
    denial#>>'{requester,principalId}',denial)
  ON CONFLICT (command_id) DO NOTHING;
  IF NOT EXISTS (SELECT 1 FROM v2.brain_registry_recovery_receipts receipt WHERE
    (receipt.command_id,receipt.command_digest,receipt.kind,receipt.target_digest,receipt.environment_id,
      receipt.caller_scope_id,receipt.requester_actor_id,receipt.requester_principal_id,receipt.denial)=
    ($1->>'commandId',$1->>'commandDigest',$1->>'kind',computed_target_digest,$1->>'environmentId',
      $1->>'callerScopeId',$1#>>'{requester,actorId}',$1#>>'{requester,principalId}',$1)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_receipt_conflict' USING ERRCODE='23505';
  END IF;
  RETURN true;
END
$$;
ALTER FUNCTION v2.authorize_brain_route_recovery(jsonb) OWNER TO v2_registry_controller;
REVOKE ALL ON FUNCTION v2.authorize_brain_route_recovery(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.authorize_brain_route_recovery(jsonb) TO v2_recovery;

CREATE FUNCTION v2.authorize_brain_credential_recovery(denial jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE computed_target_digest text; held_status text; replayed boolean;
BEGIN
  IF denial->>'kind'<>'revoke_brain_principal_credential'
      OR v2.brain_registry_recovery_denial_valid(denial) IS NOT TRUE
      OR (denial#>>'{requester,actorId}',denial#>>'{requester,principalId}') IS DISTINCT FROM
         (v2.setting('actor'),v2.setting('principal'))
      OR v2.brain_registry_writer_authorized(denial->>'environmentId',denial->>'callerScopeId',
        denial->>'brainScopeId',denial->>'brainId') IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE='42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',denial->>'environmentId',
    denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId'),0));
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',denial->>'environmentId',
    denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',denial->>'principalId'),0));
  replayed := EXISTS (SELECT 1 FROM v2.brain_registry_denials projected
    WHERE projected.command_id=$1->>'commandId' AND projected.command_digest=$1->>'commandDigest'
      AND projected.kind=$1->>'kind' AND projected.denial=$1);
  SELECT credential.status INTO held_status FROM v2.brain_principal_credentials credential
    WHERE (credential.environment_id,credential.caller_scope_id,credential.brain_scope_id,credential.brain_id,
      credential.generation,credential.principal_id,credential.actor_id,credential.credential_epoch,
      credential.grant_id,credential.grant_revision,credential.grant_epoch)=
      (denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
      (denial->>'generation')::bigint,denial->>'principalId',denial->>'actorId',
      (denial->>'expectedEpoch')::bigint,denial#>>'{grant,grantId}',
      (denial#>>'{grant,revision}')::bigint,(denial#>>'{grant,revokeEpoch}')::bigint)
    FOR UPDATE;
  IF NOT FOUND OR (NOT replayed AND held_status<>'active')
      OR (replayed AND NOT (held_status IN ('revocation_pending','revoked')
        AND EXISTS (SELECT 1 FROM v2.brain_principal_credentials marker WHERE
        (marker.environment_id,marker.caller_scope_id,marker.brain_scope_id,marker.brain_id,marker.generation,
          marker.principal_id,marker.actor_id,marker.credential_epoch,marker.status,marker.provision_command_id,
          marker.provision_command_digest)=
        (denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
          (denial->>'generation')::bigint,denial->>'principalId',denial->>'actorId',
          (denial->>'markerEpoch')::bigint,'revoked',denial->>'commandId',denial->>'commandDigest')))) THEN
    RAISE EXCEPTION 'brain_credential_revoke_conflict' USING ERRCODE='40001';
  END IF;
  computed_target_digest := encode(sha256(convert_to(v2.brain_registry_canonical_json(jsonb_build_object(
    'kind',denial->>'kind','environmentId',denial->>'environmentId','callerScopeId',denial->>'callerScopeId',
    'brainScopeId',denial->>'brainScopeId','brainId',denial->>'brainId',
    'generation',(denial->>'generation')::bigint,'principalId',denial->>'principalId',
    'actorId',denial->>'actorId','expectedEpoch',(denial->>'expectedEpoch')::bigint,
    'markerEpoch',(denial->>'markerEpoch')::bigint,'grant',denial->'grant'
  )),'UTF8')),'hex');
  INSERT INTO v2.brain_registry_recovery_receipts
    (command_id,command_digest,kind,target_digest,environment_id,caller_scope_id,
      requester_actor_id,requester_principal_id,denial)
  VALUES (denial->>'commandId',denial->>'commandDigest',denial->>'kind',computed_target_digest,
    denial->>'environmentId',denial->>'callerScopeId',denial#>>'{requester,actorId}',
    denial#>>'{requester,principalId}',denial)
  ON CONFLICT (command_id) DO NOTHING;
  IF NOT EXISTS (SELECT 1 FROM v2.brain_registry_recovery_receipts receipt WHERE
    (receipt.command_id,receipt.command_digest,receipt.kind,receipt.target_digest,receipt.environment_id,
      receipt.caller_scope_id,receipt.requester_actor_id,receipt.requester_principal_id,receipt.denial)=
    ($1->>'commandId',$1->>'commandDigest',$1->>'kind',computed_target_digest,$1->>'environmentId',
      $1->>'callerScopeId',$1#>>'{requester,actorId}',$1#>>'{requester,principalId}',$1)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_receipt_conflict' USING ERRCODE='23505';
  END IF;
  RETURN true;
END
$$;
ALTER FUNCTION v2.authorize_brain_credential_recovery(jsonb) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.authorize_brain_credential_recovery(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.authorize_brain_credential_recovery(jsonb) TO v2_recovery;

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
GRANT SELECT (sequence,entry_hash,command_id,command_digest,kind,denial)
  ON v2.brain_registry_denials TO v2_registry_controller, v2_credential_provisioner;
GRANT SELECT (kind,denial) ON v2.brain_registry_denials TO v2_policy;

CREATE FUNCTION v2.replay_brain_route_denial(
  denial_sequence bigint, denial_hash text, denial jsonb
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE route_status text;
BEGIN
  IF denial->>'kind'<>'revoke_brain_route_generation'
      OR v2.brain_registry_recovery_denial_valid(denial) IS NOT TRUE
      OR NOT EXISTS (SELECT 1 FROM v2.brain_registry_denials projected
        WHERE (projected.sequence,projected.entry_hash,projected.denial)=(denial_sequence,denial_hash,$3)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_projection_mismatch' USING ERRCODE='23514';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',denial->>'environmentId',
    denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId'),0));
  SELECT route.status INTO route_status FROM v2.brain_route_generations route
    WHERE (route.environment_id,route.caller_scope_id,route.brain_scope_id,route.brain_id,route.generation)=
      (denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
        (denial->>'generation')::bigint) FOR UPDATE;
  IF NOT FOUND OR route_status NOT IN (denial->>'expectedStatus','revoked') THEN
    RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE='40001';
  END IF;
  IF route_status<>'revoked' THEN
    UPDATE v2.brain_route_generations SET status='revoked',revoked_at=clock_timestamp()
    WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation)=
      (denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
        (denial->>'generation')::bigint);
  END IF;
  PERFORM v2.brain_route_close_credentials(denial->>'environmentId',denial->>'callerScopeId',
    denial->>'brainScopeId',denial->>'brainId',(denial->>'generation')::bigint);
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,principal_id,actor_id,reason,correlation_id)
  VALUES ((denial->>'eventId')::uuid,denial->>'commandId',denial->>'commandDigest','route_revoked',
    denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
    (denial->>'generation')::bigint,denial#>>'{requester,principalId}',denial#>>'{requester,actorId}',
    denial->>'reason',denial->>'correlationId') ON CONFLICT DO NOTHING;
  IF NOT EXISTS (SELECT 1 FROM v2.brain_provider_events event
    WHERE (event.event_id,event.idempotency_key,event.command_digest,event.event_type,event.environment_id,
      event.caller_scope_id,event.brain_scope_id,event.brain_id,event.generation,event.principal_id,event.actor_id,
      event.reason,event.correlation_id)=((denial->>'eventId')::uuid,denial->>'commandId',denial->>'commandDigest',
      'route_revoked',denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
      (denial->>'generation')::bigint,denial#>>'{requester,principalId}',denial#>>'{requester,actorId}',
      denial->>'reason',denial->>'correlationId')) THEN
    RAISE EXCEPTION 'brain_registry_recovery_audit_mismatch' USING ERRCODE='23505';
  END IF;
END
$$;
ALTER FUNCTION v2.replay_brain_route_denial(bigint,text,jsonb) OWNER TO v2_registry_controller;
REVOKE ALL ON FUNCTION v2.replay_brain_route_denial(bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.replay_brain_route_denial(bigint,text,jsonb) TO v2_recovery;

CREATE FUNCTION v2.replay_brain_credential_denial(
  denial_sequence bigint, denial_hash text, denial jsonb
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE held v2.brain_principal_credentials%ROWTYPE; marker_epoch bigint := (denial->>'markerEpoch')::bigint;
BEGIN
  IF denial->>'kind'<>'revoke_brain_principal_credential'
      OR v2.brain_registry_recovery_denial_valid(denial) IS NOT TRUE
      OR NOT EXISTS (SELECT 1 FROM v2.brain_registry_denials projected
        WHERE (projected.sequence,projected.entry_hash,projected.denial)=(denial_sequence,denial_hash,$3)) THEN
    RAISE EXCEPTION 'brain_registry_recovery_projection_mismatch' USING ERRCODE='23514';
  END IF;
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
  IF NOT FOUND OR held.status NOT IN ('active','revocation_pending','revoked') THEN
    RAISE EXCEPTION 'brain_credential_revoke_conflict' USING ERRCODE='40001';
  END IF;
  IF held.status='active' THEN
    UPDATE v2.brain_principal_credentials SET status='revocation_pending',revoked_at=clock_timestamp()
    WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,credential_epoch)=
      (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,
        held.principal_id,held.credential_epoch);
  END IF;
  INSERT INTO v2.brain_principal_credentials
    (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance,principal_id,actor_id,
      credential_epoch,grant_id,grant_revision,grant_epoch,status,effective_at,revoked_at,
      provision_command_id,provision_command_digest)
  VALUES (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,
    held.provider_instance,held.principal_id,held.actor_id,marker_epoch,held.grant_id,held.grant_revision,
    held.grant_epoch,'revoked',clock_timestamp(),clock_timestamp(),denial->>'commandId',denial->>'commandDigest')
  ON CONFLICT DO NOTHING;
  IF NOT EXISTS (SELECT 1 FROM v2.brain_principal_credentials marker WHERE
    (marker.environment_id,marker.caller_scope_id,marker.brain_scope_id,marker.brain_id,marker.generation,
      marker.principal_id,marker.actor_id,marker.credential_epoch,marker.grant_id,marker.grant_revision,
      marker.grant_epoch,marker.status,marker.provision_command_id,marker.provision_command_digest)=
    (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,held.principal_id,
      held.actor_id,marker_epoch,held.grant_id,held.grant_revision,held.grant_epoch,'revoked',
      denial->>'commandId',denial->>'commandDigest')) THEN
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
END
$$;
ALTER FUNCTION v2.replay_brain_credential_denial(bigint,text,jsonb) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.replay_brain_credential_denial(bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.replay_brain_credential_denial(bigint,text,jsonb) TO v2_recovery;

-- Reconciliation proves every signed registry denial, including entries already below the restored watermark.
CREATE FUNCTION v2.brain_registry_denial_effective(entry_body jsonb) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.brain_registry_recovery_denial_valid(entry_body)
    AND EXISTS (SELECT 1 FROM v2.brain_registry_denials projected WHERE projected.denial=entry_body)
    AND CASE entry_body->>'kind'
      WHEN 'revoke_brain_route_generation' THEN
        EXISTS (SELECT 1 FROM v2.brain_route_generations route WHERE
          (route.environment_id,route.caller_scope_id,route.brain_scope_id,route.brain_id,route.generation,route.status)=
          (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
            entry_body->>'brainId',(entry_body->>'generation')::bigint,'revoked'))
        AND NOT EXISTS (SELECT 1 FROM v2.brain_principal_credentials credential WHERE
          (credential.environment_id,credential.caller_scope_id,credential.brain_scope_id,credential.brain_id,
            credential.generation,credential.status)=
          (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
            entry_body->>'brainId',(entry_body->>'generation')::bigint,'active'))
        AND EXISTS (SELECT 1 FROM v2.brain_provider_events event WHERE
          (event.event_id,event.idempotency_key,event.command_digest,event.event_type,event.environment_id,
            event.caller_scope_id,event.brain_scope_id,event.brain_id,event.generation,event.principal_id,
            event.actor_id,event.reason,event.correlation_id)=
          ((entry_body->>'eventId')::uuid,entry_body->>'commandId',entry_body->>'commandDigest','route_revoked',
            entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
            entry_body->>'brainId',(entry_body->>'generation')::bigint,entry_body#>>'{requester,principalId}',
            entry_body#>>'{requester,actorId}',entry_body->>'reason',entry_body->>'correlationId'))
      WHEN 'revoke_brain_principal_credential' THEN
        EXISTS (SELECT 1 FROM v2.brain_principal_credentials held WHERE
          (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,
            held.principal_id,held.actor_id,held.credential_epoch,held.grant_id,held.grant_revision,held.grant_epoch)=
          (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
            entry_body->>'brainId',(entry_body->>'generation')::bigint,entry_body->>'principalId',
            entry_body->>'actorId',(entry_body->>'expectedEpoch')::bigint,entry_body#>>'{grant,grantId}',
            (entry_body#>>'{grant,revision}')::bigint,(entry_body#>>'{grant,revokeEpoch}')::bigint)
          AND (held.status='revocation_pending' OR (held.status='revoked'
            AND EXISTS (SELECT 1 FROM v2.brain_provider_events ack WHERE
              (ack.event_type,ack.environment_id,ack.caller_scope_id,ack.brain_scope_id,ack.brain_id,ack.generation,
                ack.credential_epoch,ack.principal_id,ack.actor_id,ack.reason,ack.grant_id,ack.grant_revision,
                ack.grant_epoch)=
              ('reconciled',held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,
                held.generation,held.credential_epoch,held.principal_id,held.actor_id,'credential_revocation_ack',
                held.grant_id,held.grant_revision,held.grant_epoch)))))
        AND EXISTS (SELECT 1 FROM v2.brain_principal_credentials marker WHERE
          (marker.environment_id,marker.caller_scope_id,marker.brain_scope_id,marker.brain_id,marker.generation,
            marker.principal_id,marker.actor_id,marker.credential_epoch,marker.status,marker.provision_command_id,
            marker.provision_command_digest)=
          (entry_body->>'environmentId',entry_body->>'callerScopeId',entry_body->>'brainScopeId',
            entry_body->>'brainId',(entry_body->>'generation')::bigint,entry_body->>'principalId',
            entry_body->>'actorId',(entry_body->>'markerEpoch')::bigint,'revoked',entry_body->>'commandId',
            entry_body->>'commandDigest'))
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
  INSERT INTO v2.brain_registry_denials
    (sequence,entry_hash,command_id,command_digest,kind,environment_id,caller_scope_id,brain_scope_id,
      brain_id,generation,expected_status,principal_id,actor_id,expected_epoch,marker_epoch,event_id,
      idempotency_key,requester_actor_id,requester_principal_id,correlation_id,reason,
      grant_id,grant_revision,grant_epoch,denial)
  VALUES (denial_sequence,denial_hash,denial->>'commandId',denial->>'commandDigest',denial->>'kind',
    denial->>'environmentId',denial->>'callerScopeId',denial->>'brainScopeId',denial->>'brainId',
    (denial->>'generation')::bigint,denial->>'expectedStatus',denial->>'principalId',denial->>'actorId',
    (denial->>'expectedEpoch')::bigint,(denial->>'markerEpoch')::bigint,(denial->>'eventId')::uuid,
    denial->>'idempotencyKey',denial#>>'{requester,actorId}',denial#>>'{requester,principalId}',
    denial->>'correlationId',denial->>'reason',denial#>>'{grant,grantId}',
    (denial#>>'{grant,revision}')::bigint,(denial#>>'{grant,revokeEpoch}')::bigint,denial);
  IF denial->>'kind'='revoke_brain_route_generation' THEN
    PERFORM v2.replay_brain_route_denial(denial_sequence,denial_hash,denial);
  ELSE
    PERFORM v2.replay_brain_credential_denial(denial_sequence,denial_hash,denial);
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
  RETURN NEW;
END
$$;
ALTER FUNCTION v2.guard_brain_credential_tombstone() OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.guard_brain_credential_tombstone() FROM PUBLIC;
CREATE TRIGGER guard_brain_route_tombstone BEFORE INSERT OR UPDATE ON v2.brain_route_generations
  FOR EACH ROW EXECUTE FUNCTION v2.guard_brain_route_tombstone();
CREATE TRIGGER guard_brain_credential_tombstone BEFORE INSERT OR UPDATE ON v2.brain_principal_credentials
  FOR EACH ROW EXECUTE FUNCTION v2.guard_brain_credential_tombstone();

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
