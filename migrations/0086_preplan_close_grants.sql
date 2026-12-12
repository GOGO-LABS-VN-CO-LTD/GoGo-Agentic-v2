-- Grant inserts take the recovery gate exclusively. Take it before the Goal lock
-- so another command cannot hold a shared gate lock while waiting for this Goal.
GRANT CREATE ON SCHEMA v2 TO v2_recovery;
CREATE FUNCTION v2.lock_preplan_close_gate(watermark text,head_hash text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
BEGIN
  IF session_user <> 'g5_control' OR NOT pg_has_role(session_user,'v2_runtime_admin','SET') THEN
    RETURN false;
  END IF;
  RETURN COALESCE((SELECT g.is_open AND g.watermark::text=$1 AND g.head=$2
    FROM v2.recovery_gate g WHERE g.singleton FOR UPDATE), false);
END $$;
ALTER FUNCTION v2.lock_preplan_close_gate(text,text) OWNER TO v2_recovery;
REVOKE CREATE ON SCHEMA v2 FROM v2_recovery;
REVOKE ALL ON FUNCTION v2.lock_preplan_close_gate(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_preplan_close_gate(text,text) TO v2_app;

-- Only the trusted signing path (v2_provision) and the grant resolver
-- (v2_policy) may compute tags. The control login holds neither role.
CREATE TABLE v2.preplan_close_attestation_key (
  singleton boolean PRIMARY KEY CHECK (singleton),
  secret bytea NOT NULL CHECK (octet_length(secret)=32)
);
REVOKE ALL ON v2.preplan_close_attestation_key FROM PUBLIC;
INSERT INTO v2.preplan_close_attestation_key VALUES (true,v2_stop_crypto.gen_random_bytes(32));
ALTER TABLE v2.preplan_close_attestation_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.preplan_close_attestation_key FORCE ROW LEVEL SECURITY;
CREATE POLICY preplan_close_attestation_key_read ON v2.preplan_close_attestation_key
  FOR SELECT TO v2_owner USING (singleton);

CREATE FUNCTION v2.preplan_close_attestation(claims jsonb,proof v2.digest)
RETURNS v2.digest LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  SELECT encode(v2_stop_crypto.hmac(
    convert_to(v2.g5_canonical_digest(jsonb_build_array('g5-preplan-close-v1',claims,proof)),'UTF8'),
    k.secret,'sha256'),'hex')::v2.digest
  FROM v2.preplan_close_attestation_key k WHERE k.singleton
$$;
REVOKE ALL ON FUNCTION v2.preplan_close_attestation(jsonb,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.preplan_close_attestation(jsonb,v2.digest) TO v2_policy,v2_provision;

CREATE TABLE v2.preplan_close_issuances (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  proof_digest v2.digest NOT NULL,
  old_grant jsonb NOT NULL,
  grant_id v2.id NOT NULL,
  claims jsonb NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  cancel_binding jsonb NOT NULL,
  finish_binding jsonb NOT NULL,
  PRIMARY KEY (scope_id,goal_id),
  UNIQUE (scope_id,proof_digest),
  UNIQUE (scope_id,grant_id),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals,
  FOREIGN KEY (scope_id,grant_id) REFERENCES v2.grant_epochs,
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '5 minutes')
);
ALTER TABLE v2.preplan_close_issuances ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.preplan_close_issuances FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON v2.preplan_close_issuances TO v2_policy;
CREATE POLICY preplan_close_issuance_read ON v2.preplan_close_issuances FOR SELECT TO v2_policy
  USING (scope_id=v2.selected_scope());
CREATE POLICY preplan_close_issuance_append ON v2.preplan_close_issuances FOR INSERT TO v2_policy
  WITH CHECK (v2.g5_preplan_close_actor(scope_id));

GRANT INSERT ON v2.grant_epochs, v2.grants TO v2_policy;
CREATE POLICY preplan_close_grant_append ON v2.grants FOR INSERT TO v2_policy
  WITH CHECK (v2.g5_preplan_close_actor(scope_id) AND grant_id ~ '^g5-preplan-close-[0-9a-f]{64}$'
    AND (resource_kind,action,purpose) = ('goal','control','execution') AND issued_policy_digest = v2.setting('policy'));
CREATE POLICY preplan_close_epoch_append ON v2.grant_epochs FOR INSERT TO v2_policy
  WITH CHECK (v2.g5_preplan_close_actor(scope_id) AND grant_id ~ '^g5-preplan-close-[0-9a-f]{64}$'
    AND revision=1 AND revoke_epoch=0);
GRANT EXECUTE ON FUNCTION v2.policy_grant_row(jsonb), v2.store_policy_grant(v2.grants) TO v2_policy;
GRANT EXECUTE ON FUNCTION v2.g5_canonical_digest(jsonb), v2.brain_registry_canonical_json(jsonb) TO v2_policy;
GRANT SELECT (revision,sequence,workflow_sequence,workflow_phase,workflow_lineage,workflow_token,admission_open)
  ON v2.goal_heads TO v2_policy;
GRANT SELECT (grant_revision,grant_epoch) ON v2.policy_decisions TO v2_policy;

GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.resolve_preplan_close_grant(s text,g text,old_ref jsonb,claims jsonb,proof v2.digest,policy_id text,
  issue boolean,attestation v2.digest)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
DECLARE
  original v2.grants;
  saved v2.preplan_close_issuances;
  grant_key v2.id := 'g5-preplan-close-' || proof;
  at_time timestamptz := date_trunc('milliseconds',clock_timestamp());
  until_time timestamptz := least(at_time + interval '5 minutes', date_trunc('milliseconds', (claims->>'expiresAt')::timestamptz));
  cancel_id text;
  finish_id text;
  command_base jsonb;
  cancel_binding jsonb;
  finish_binding jsonb;
BEGIN
  IF NOT v2.g5_preplan_close_actor(s)
    OR (claims->>'action',v2.json_scope(claims#>'{path,scope}'),claims#>>'{path,goalId}',
      claims#>>'{owner,actorId}',claims#>>'{owner,principalId}',claims->>'environmentId',claims->>'fromPolicyDigest')
      IS DISTINCT FROM ('close-preplan-goal'::text,s,g,v2.setting('actor'),v2.setting('principal'),
        v2.setting('environment'),v2.setting('policy'))
    OR NOT EXISTS (SELECT 1 FROM v2.deployment WHERE singleton
      AND (environment_id,policy_digest)=(claims->>'environmentId',claims->>'fromPolicyDigest'))
    OR claims->>'expiresAt' IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT gr.* INTO original
  FROM v2.grants gr JOIN v2.grant_epochs e USING (scope_id,grant_id,revision,revoke_epoch,policy_version)
    JOIN v2.memberships issuer ON (issuer.scope_id,issuer.actor_id,issuer.principal_id)
      = (gr.grantor_scope,gr.grantor_actor,gr.grantor_principal) AND issuer.active
  WHERE (gr.scope_id,gr.grant_id::text,gr.revision::text,gr.revoke_epoch::text)
    = (s,old_ref->>'grantId',old_ref->>'revision',old_ref->>'revokeEpoch')
    AND (gr.grantee_scope,gr.grantee_actor,gr.grantee_principal)=(s,v2.setting('actor'),v2.setting('principal'))
    AND (gr.resource_kind,gr.resource_id,gr.action,gr.purpose,gr.policy_version)=('goal',g,'control','execution',policy_id)
    AND gr.body#>'{capability,resource}' = jsonb_build_object('kind','goal','resourceId',g,'scope',claims#>'{path,scope}')
    AND gr.parent_id IS NULL AND gr.body->>'kind' = 'direct' AND gr.issued_at <= at_time
    AND gr.grant_id !~ '^g5-preplan-close-[0-9a-f]{64}$'
    AND NOT EXISTS (SELECT 1 FROM v2.denials d WHERE (d.scope_id,d.kind,d.target_id)=(s,'revoke_grant',gr.grant_id));
  IF NOT FOUND THEN RETURN NULL; END IF;

  SELECT * INTO saved FROM v2.preplan_close_issuances r WHERE (r.scope_id,r.goal_id)=(s,g);
  IF FOUND THEN
    IF (saved.proof_digest,saved.old_grant,saved.claims)
      IS DISTINCT FROM (proof,old_ref,claims) THEN RETURN NULL; END IF;
    RETURN jsonb_build_object('grantId',saved.grant_id,'revision',1,'revokeEpoch',0);
  END IF;
  IF until_time <= at_time THEN RETURN '"proof_expired"'::jsonb; END IF;
  IF original.expires_at > at_time THEN RETURN '"live"'::jsonb; END IF;
  IF issue IS NOT TRUE THEN RETURN '"expired"'::jsonb; END IF;
  IF attestation IS NULL OR sha256(decode(attestation,'hex'))
      IS DISTINCT FROM sha256(decode(v2.preplan_close_attestation(claims,proof),'hex')) THEN
    RETURN NULL;
  END IF;

  -- The attestation binds the Owner-signed proof. The CLI also checks the create
  -- event and pinned Temporal execution before recording the close fence.
  IF NOT EXISTS (SELECT 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id)=(s,g)
      AND (h.preplan_close_digest,h.workflow_key,h.workflow_lineage::text,h.recovery_generation::text)
        =(proof,claims->>'workflowKey',claims->>'lineage',claims->>'generation')
      AND h.workflow_token=claims#>>'{createCursor,token}' AND claims#>>'{createCursor,sequence}'='1'
      AND h.sequence=1 AND h.revision=1 AND h.workflow_sequence=1 AND h.workflow_phase='intake' AND NOT h.admission_open)
    THEN RETURN NULL; END IF;

  cancel_id := v2.g5_canonical_digest(jsonb_build_object('proofDigest',proof,'operation','cancel'));
  finish_id := v2.g5_canonical_digest(jsonb_build_object('proofDigest',proof,'operation','finish_cancel'));
  command_base := jsonb_build_object('kind','goal_control','path',claims->'path','correlationId',proof);
  cancel_binding := jsonb_build_object('commandId',cancel_id,'requestHash',v2.g5_canonical_digest(command_base ||
    jsonb_build_object('commandId',cancel_id,'eventId',cancel_id,'expectedRevision',1,
      'control',jsonb_build_object('kind','cancel','confirmed',true,'reason',claims->'reason'))));
  finish_binding := jsonb_build_object('commandId',finish_id,'requestHash',v2.g5_canonical_digest(command_base ||
    jsonb_build_object('commandId',finish_id,'eventId',finish_id,'expectedRevision',2,
      'control',jsonb_build_object('kind','finish_cancel','evidence',claims->'evidence'))));

  PERFORM v2.store_policy_grant(v2.policy_grant_row(original.body || jsonb_build_object(
    'grantId',grant_key,'revision',1,'revokeEpoch',0,'grantor',claims->'owner','delegationAllowed',false,
    'issuedAt',to_char(at_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'expiresAt',to_char(until_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))));
  INSERT INTO v2.preplan_close_issuances
    VALUES (s,g,proof,old_ref,grant_key,claims,at_time,until_time,cancel_binding,finish_binding);
  RETURN jsonb_build_object('grantId',grant_key,'revision',1,'revokeEpoch',0);
END $$;
ALTER FUNCTION v2.resolve_preplan_close_grant(text,text,jsonb,jsonb,v2.digest,text,boolean,v2.digest) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.resolve_preplan_close_grant(text,text,jsonb,jsonb,v2.digest,text,boolean,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.resolve_preplan_close_grant(text,text,jsonb,jsonb,v2.digest,text,boolean,v2.digest) TO v2_app;

CREATE FUNCTION v2.preplan_close_grant_allows(grant_key text,goal_key text,command_key text,request_hash text,
  correlation text,expected_revision bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.preplan_close_issuances r
    WHERE (r.scope_id,r.grant_id,r.goal_id,r.proof_digest)=(v2.selected_scope(),grant_key,goal_key,correlation)
      AND v2.g5_preplan_close_actor(r.scope_id)
      AND (r.claims#>>'{owner,actorId}',r.claims#>>'{owner,principalId}',r.claims->>'environmentId',r.claims->>'fromPolicyDigest')
        =(v2.setting('actor'),v2.setting('principal'),v2.setting('environment'),v2.setting('policy'))
      AND CASE expected_revision
        WHEN 1 THEN (command_key,request_hash)=(r.cancel_binding->>'commandId',r.cancel_binding->>'requestHash')
        WHEN 2 THEN (command_key,request_hash)=(r.finish_binding->>'commandId',r.finish_binding->>'requestHash')
        ELSE false END)
$$;
ALTER FUNCTION v2.preplan_close_grant_allows(text,text,text,text,text,bigint) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.preplan_close_grant_allows(text,text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.preplan_close_grant_allows(text,text,text,text,text,bigint) TO v2_app;

-- SQL also checks the eventual inbox hash, including callers of the receipt function
-- outside Commands. The issuance must commit with the authorized cancel.
CREATE FUNCTION v2.check_preplan_close_grant_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
DECLARE
  allowed boolean;
BEGIN
  IF TG_TABLE_NAME = 'preplan_close_issuances' THEN
    SELECT EXISTS (SELECT 1 FROM v2.policy_decisions d
      WHERE (d.scope_id,d.goal_id,d.grant_id,d.command_id)=(NEW.scope_id,NEW.goal_id,NEW.grant_id,NEW.cancel_binding->>'commandId')
        AND (d.grant_revision,d.grant_epoch,d.operation,d.outcome,d.binding_kind)=(1,0,'goal.control.owner','allow','command'))
      INTO allowed;
  ELSE
    SELECT EXISTS (SELECT 1 FROM v2.inbox i
      JOIN v2.preplan_close_issuances r ON (r.scope_id,r.goal_id,r.grant_id)=(NEW.scope_id,NEW.goal_id,NEW.grant_id)
      WHERE (i.scope_id,i.goal_id,i.command_id)=(NEW.scope_id,NEW.goal_id,NEW.command_id)
        AND (NEW.grant_revision,NEW.grant_epoch,NEW.operation,NEW.binding_kind)=(1,0,'goal.control.owner','command')
        AND r.expires_at > clock_timestamp()
        AND (i.actor_id,i.principal_id)=(NEW.actor_id,NEW.principal_id)
        AND v2.preplan_close_grant_allows(NEW.grant_id,NEW.goal_id,NEW.command_id,i.request_hash,NEW.correlation_id,
          (i.body->>'sequence')::bigint - 1))
      INTO allowed;
  END IF;
  IF NOT allowed THEN RAISE EXCEPTION 'preplan_close_grant_binding' USING ERRCODE='42501'; END IF;
  RETURN NULL;
END $$;
ALTER FUNCTION v2.check_preplan_close_grant_receipt() OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.check_preplan_close_grant_receipt() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER preplan_close_issuance_link AFTER INSERT ON v2.preplan_close_issuances
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION v2.check_preplan_close_grant_receipt();
CREATE CONSTRAINT TRIGGER preplan_close_command_link AFTER INSERT ON v2.policy_decisions
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
  WHEN (NEW.outcome='allow' AND NEW.grant_id ~ '^g5-preplan-close-[0-9a-f]{64}$')
  EXECUTE FUNCTION v2.check_preplan_close_grant_receipt();
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;

-- Publication and adoption share this helper with ordinary Owner control grants.
CREATE OR REPLACE FUNCTION v2.lock_g5_owner(target_scope text,target_goal v2.id,grant_key v2.id,grant_revision v2.counter,grant_epoch v2.counter)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF grant_key ~ '^g5-preplan-close-[0-9a-f]{64}$' OR (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
      AND v2.owned(target_scope,'command') AND v2.setting('role')='owner' AND v2.setting('channel')='cli'
      AND v2.setting('purpose')='execution' AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))) IS NOT TRUE
      OR NOT EXISTS (SELECT 1 FROM v2.policy_caller_grants(target_scope,grant_key,grant_revision,grant_epoch,
        'goal',target_goal,'goal.control.owner')) THEN
    RETURN false;
  END IF;
  PERFORM 1 FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id,g.owner_actor,g.owner_id)=(target_scope,target_goal,v2.setting('actor'),v2.setting('principal'))
    FOR UPDATE OF h;
  RETURN FOUND;
END $$;
