-- G4 PR-D D1: authenticated Brain provider registry and its narrow mutation boundary.
-- Cluster provisioning must create the NOLOGIN roles checked below before this migration runs.
DO $$
DECLARE role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[
    'v2_owner', 'v2_runtime_admin', 'v2_app', 'v2_registry_controller',
    'v2_credential_provisioner', 'v2_registry_audit',
    'v2_registry_route_writer', 'v2_registry_credential_writer'
  ] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles
      WHERE rolname = role_name AND NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
    ) THEN
      RAISE EXCEPTION 'brain_registry_role_not_hardened:%', role_name USING ERRCODE = '42501';
    END IF;
    IF role_name IN ('v2_registry_controller','v2_credential_provisioner','v2_registry_audit')
        AND NOT pg_has_role('v2_owner', role_name, 'MEMBER') THEN
      RAISE EXCEPTION 'brain_registry_owner_membership_missing:%', role_name USING ERRCODE = '42501';
    END IF;
  END LOOP;
  IF EXISTS (
    SELECT 1 FROM unnest(ARRAY['v2_app','v2_runtime_admin']) AS broad(role_name)
    CROSS JOIN unnest(ARRAY['v2_registry_route_writer','v2_registry_credential_writer',
      'v2_registry_controller','v2_credential_provisioner','v2_registry_audit']) AS privileged(role_name)
    WHERE pg_has_role(broad.role_name, privileged.role_name, 'MEMBER')
  ) THEN
    RAISE EXCEPTION 'brain_registry_broad_runtime_membership' USING ERRCODE = '42501';
  END IF;
END
$$;

GRANT USAGE ON SCHEMA v2 TO v2_registry_controller, v2_credential_provisioner, v2_registry_audit,
  v2_registry_route_writer, v2_registry_credential_writer;
GRANT CREATE ON SCHEMA v2 TO v2_policy, v2_registry_controller, v2_credential_provisioner;
GRANT EXECUTE ON FUNCTION v2.setting(text) TO v2_registry_controller, v2_credential_provisioner, v2_registry_audit;
GRANT EXECUTE ON FUNCTION v2.selected_scope() TO v2_registry_audit;
GRANT EXECUTE ON FUNCTION v2.scope_key(text,text,text,text), v2.binding(text) TO v2_registry_audit;

-- Registry JSON is control metadata only. Reject JSON null recursively and names that could carry native secrets.
CREATE FUNCTION v2.brain_registry_safe_json(payload_json jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
DECLARE item record;
BEGIN
  IF jsonb_typeof(payload_json) = 'null' THEN RETURN false; END IF;
  IF jsonb_typeof(payload_json) = 'object' THEN
    FOR item IN SELECT entry.key AS item_key, entry.value AS child FROM jsonb_each(payload_json) AS entry LOOP
      IF lower(item.item_key) ~ '(jwt|password|passwd|secret|signing.?key|private.?key|bearer|token|authorization|api.?key|cookie)'
          OR v2.brain_registry_safe_json(item.child) IS NOT TRUE THEN
        RETURN false;
      END IF;
    END LOOP;
  ELSIF jsonb_typeof(payload_json) = 'array' THEN
    FOR item IN SELECT entry.value AS child FROM jsonb_array_elements(payload_json) AS entry LOOP
      IF v2.brain_registry_safe_json(item.child) IS NOT TRUE THEN RETURN false; END IF;
    END LOOP;
  END IF;
  RETURN true;
END
$$;
REVOKE ALL ON FUNCTION v2.brain_registry_safe_json(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_safe_json(jsonb)
  TO v2_registry_controller, v2_credential_provisioner;

CREATE FUNCTION v2.brain_registry_canonical_json(payload_json jsonb) RETURNS text
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
DECLARE canonical text;
BEGIN
  CASE jsonb_typeof(payload_json)
    WHEN 'object' THEN
      SELECT '{' || COALESCE(string_agg(to_jsonb(entry.key)::text || ':' ||
        v2.brain_registry_canonical_json(entry.value), ',' ORDER BY entry.key COLLATE "C"), '') || '}'
      INTO canonical FROM jsonb_each(payload_json) AS entry;
    WHEN 'array' THEN
      SELECT '[' || COALESCE(string_agg(v2.brain_registry_canonical_json(entry.value), ',' ORDER BY entry.ordinality), '') || ']'
      INTO canonical FROM jsonb_array_elements(payload_json) WITH ORDINALITY AS entry(value, ordinality);
    ELSE canonical := payload_json::text;
  END CASE;
  RETURN canonical;
END
$$;
REVOKE ALL ON FUNCTION v2.brain_registry_canonical_json(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_canonical_json(jsonb) TO v2_registry_controller;

CREATE FUNCTION v2.brain_registry_manifest_valid(candidate jsonb, expected_generation bigint) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_typeof(candidate) = 'object'
    AND candidate - ARRAY['version','provider','adapterVersion','apiVersion','generation','restrictedSearch',
      'principalCredential','opaqueDatasetId','provenance','retrievalOnlyModes','operations'] = '{}'::jsonb
    AND jsonb_typeof(candidate->'version') = 'number' AND candidate->'version' = '1'::jsonb
    AND jsonb_typeof(candidate->'provider') = 'string' AND candidate->>'provider' = 'cognee'
    AND candidate->'adapterVersion' = '"1"'::jsonb
    AND candidate->'apiVersion' = '"1.0.0"'::jsonb
    AND jsonb_typeof(candidate->'generation') = 'number'
    AND candidate->'generation' = to_jsonb(expected_generation)
    AND candidate->'restrictedSearch' = 'true'::jsonb
    AND candidate->'principalCredential' = 'true'::jsonb
    AND candidate->'opaqueDatasetId' = 'true'::jsonb
    AND candidate->'provenance' = 'true'::jsonb
    AND jsonb_typeof(candidate->'retrievalOnlyModes') = 'array'
    AND jsonb_array_length(candidate->'retrievalOnlyModes') BETWEEN 1 AND 32
    AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(candidate->'retrievalOnlyModes') AS mode(value)
      WHERE jsonb_typeof(mode.value) <> 'string'
        OR mode.value #>> '{}' !~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$')
    AND candidate->'operations' = '["retrieve","recall"]'::jsonb
$$;
REVOKE ALL ON FUNCTION v2.brain_registry_manifest_valid(jsonb,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_manifest_valid(jsonb,bigint) TO v2_registry_controller;

CREATE TABLE v2.brain_route_generations (
  environment_id v2.id NOT NULL,
  caller_scope_id text NOT NULL REFERENCES v2.scopes(scope_id),
  brain_scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  generation v2.counter NOT NULL CHECK (generation > 0),
  provider text NOT NULL DEFAULT 'cognee' CHECK (provider = 'cognee'),
  provider_instance v2.id NOT NULL,
  endpoint_id v2.id NOT NULL,
  dataset_id uuid NOT NULL,
  manifest jsonb NOT NULL CHECK (v2.brain_registry_safe_json(manifest) IS TRUE
    AND v2.brain_registry_manifest_valid(manifest, generation) IS TRUE),
  manifest_digest v2.digest NOT NULL,
  served_openapi_sha256 v2.digest NOT NULL,
  search_modes text[] NOT NULL CHECK (
    cardinality(search_modes) BETWEEN 1 AND 2
    AND search_modes <@ ARRAY['CHUNKS','CHUNKS_LEXICAL']::text[]
    AND (cardinality(search_modes) = 1 OR search_modes[1] <> search_modes[2])
  ),
  max_results integer NOT NULL CHECK (max_results BETWEEN 1 AND 256),
  expected_source_count v2.counter NOT NULL CHECK (expected_source_count BETWEEN 1 AND 256),
  attested_at timestamptz NOT NULL,
  attestation_expires_at timestamptz NOT NULL CHECK (attestation_expires_at > attested_at
    AND attestation_expires_at <= attested_at + interval '1 hour'),
  probe_attestation jsonb NOT NULL,
  status text NOT NULL CHECK (status IN ('staged','active','quiesced','revoked')),
  staged_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  activated_at timestamptz,
  revoked_at timestamptz,
  stage_command_id v2.id NOT NULL,
  stage_command_digest v2.digest NOT NULL,
  PRIMARY KEY (environment_id, caller_scope_id, brain_scope_id, brain_id, generation),
  CONSTRAINT brain_route_brain_fk FOREIGN KEY (brain_scope_id, brain_id)
    REFERENCES v2.brains(scope_id, brain_id),
  CONSTRAINT brain_route_dataset_owner UNIQUE (dataset_id),
  CONSTRAINT brain_route_generation_dataset_key UNIQUE
    (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, dataset_id),
  CONSTRAINT brain_route_generation_provider_key UNIQUE
    (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, provider_instance),
  CONSTRAINT brain_route_state_times CHECK (
    (status = 'staged' AND activated_at IS NULL AND revoked_at IS NULL)
    OR (status IN ('active','quiesced') AND activated_at IS NOT NULL AND revoked_at IS NULL)
    OR (status = 'revoked' AND revoked_at IS NOT NULL)
  ),
  CONSTRAINT brain_route_manifest_digest CHECK (manifest_digest =
    encode(sha256(convert_to(v2.brain_registry_canonical_json(manifest), 'UTF8')), 'hex')),
  CONSTRAINT brain_route_manifest_modes CHECK (manifest->'retrievalOnlyModes' = to_jsonb(search_modes)),
  CONSTRAINT brain_route_attestation_window CHECK (
    attested_at BETWEEN staged_at - interval '15 minutes' AND staged_at + interval '15 minutes'
  ),
  CONSTRAINT brain_route_probe_attestation CHECK ((
    jsonb_typeof(probe_attestation) = 'object'
    AND v2.brain_registry_safe_json(probe_attestation)
    AND probe_attestation - ARRAY['version','endpointId','datasetId','generation','servedOpenApiSha256',
      'anonymousDenied','foreignDenied','authorizedSucceeded','attestedAt','expiresAt'] = '{}'::jsonb
    AND probe_attestation->'version' = '1'::jsonb
    AND probe_attestation->>'endpointId' IS NOT DISTINCT FROM endpoint_id
    AND probe_attestation->>'datasetId' IS NOT DISTINCT FROM dataset_id::text
    AND jsonb_typeof(probe_attestation->'generation') = 'number'
    AND (probe_attestation->>'generation')::bigint IS NOT DISTINCT FROM generation
    AND probe_attestation->>'servedOpenApiSha256' IS NOT DISTINCT FROM served_openapi_sha256
    AND probe_attestation->'anonymousDenied' = 'true'::jsonb
    AND probe_attestation->'foreignDenied' = 'true'::jsonb
    AND probe_attestation->'authorizedSucceeded' = 'true'::jsonb
    AND (probe_attestation->>'attestedAt')::timestamptz IS NOT DISTINCT FROM attested_at
    AND (probe_attestation->>'expiresAt')::timestamptz IS NOT DISTINCT FROM attestation_expires_at
  ) IS TRUE)
);
CREATE UNIQUE INDEX one_active_brain_route_generation
  ON v2.brain_route_generations (environment_id, caller_scope_id, brain_scope_id, brain_id)
  WHERE status = 'active';

-- Registrations reference stable identities. Pinned mutable revisions are checked at read/activation time,
-- so a provisioning ACL or document-head update can invalidate a route without being blocked by an FK.
ALTER TABLE v2.artifacts ADD CONSTRAINT brain_registry_artifact_revision_key
  UNIQUE (scope_id, brain_id, evidence_id, revision, digest);

CREATE TABLE v2.brain_source_registrations (
  environment_id v2.id NOT NULL,
  caller_scope_id text NOT NULL,
  brain_scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  generation v2.counter NOT NULL,
  dataset_id uuid NOT NULL,
  locator_digest v2.digest NOT NULL,
  source_id v2.id NOT NULL,
  source_revision v2.id NOT NULL,
  source_acl_revision v2.counter NOT NULL,
  document_id v2.id NOT NULL,
  document_revision v2.counter NOT NULL,
  document_digest v2.digest NOT NULL,
  evidence_id v2.id NOT NULL,
  evidence_revision v2.counter NOT NULL,
  evidence_digest v2.digest NOT NULL,
  scoped_evidence jsonb NOT NULL CHECK ((
    jsonb_typeof(scoped_evidence) = 'object'
    AND v2.brain_registry_safe_json(scoped_evidence)
    AND scoped_evidence = jsonb_build_object(
      'scope', jsonb_build_object('version',1,'kind',split_part(brain_scope_id,'|',1),
        CASE split_part(brain_scope_id,'|',1) WHEN 'organization' THEN 'organizationId' ELSE 'personalDomainId' END,
        split_part(brain_scope_id,'|',2))
        || jsonb_strip_nulls(jsonb_build_object('workspaceId',NULLIF(split_part(brain_scope_id,'|',3),''),
          'productId',NULLIF(split_part(brain_scope_id,'|',4),''))),
      'brain',brain_id,'ref',jsonb_build_object('evidenceId',evidence_id,'revision',evidence_revision,'digest',evidence_digest))
  ) IS TRUE),
  provenance_digest v2.digest NOT NULL,
  use text NOT NULL CHECK (use IN ('factual_evidence','citation_only')),
  span_start bigint NOT NULL CHECK (span_start >= 0),
  span_end bigint NOT NULL CHECK (span_end > span_start AND span_end <= 1073741824),
  passage_digest v2.digest NOT NULL,
  chunk_id uuid NOT NULL,
  provider_document_id uuid NOT NULL,
  chunk_index integer NOT NULL CHECK (chunk_index BETWEEN 0 AND 1000000),
  registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, locator_digest),
  CONSTRAINT brain_source_registration_route_fk FOREIGN KEY
    (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, dataset_id)
    REFERENCES v2.brain_route_generations
      (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, dataset_id),
  CONSTRAINT brain_source_registration_source_fk FOREIGN KEY
    (brain_scope_id, brain_id, source_id)
    REFERENCES v2.sources(scope_id, brain_id, source_id),
  CONSTRAINT brain_source_registration_document_fk FOREIGN KEY
    (brain_scope_id, brain_id, document_id)
    REFERENCES v2.documents(scope_id, brain_id, document_id),
  CONSTRAINT brain_source_registration_artifact_fk FOREIGN KEY
    (brain_scope_id, brain_id, evidence_id, evidence_revision, evidence_digest)
    REFERENCES v2.artifacts(scope_id, brain_id, evidence_id, revision, digest),
  CONSTRAINT brain_source_registration_mapping UNIQUE
    (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, dataset_id,
      chunk_id, provider_document_id, chunk_index, passage_digest)
);

CREATE TABLE v2.brain_principal_credentials (
  environment_id v2.id NOT NULL,
  caller_scope_id text NOT NULL,
  brain_scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  generation v2.counter NOT NULL,
  provider_instance v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  credential_epoch v2.counter NOT NULL,
  grant_id v2.id NOT NULL,
  grant_revision v2.counter NOT NULL,
  grant_epoch v2.counter NOT NULL,
  cognee_user_id uuid,
  credential_ref v2.id,
  status text NOT NULL CHECK (status IN ('active','revocation_pending','revoked')),
  effective_at timestamptz NOT NULL,
  revoked_at timestamptz,
  provision_command_id v2.id NOT NULL,
  provision_command_digest v2.digest NOT NULL,
  PRIMARY KEY (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, principal_id, credential_epoch),
  CONSTRAINT brain_principal_credential_route_fk FOREIGN KEY
    (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, provider_instance)
    REFERENCES v2.brain_route_generations
      (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, provider_instance),
  CONSTRAINT brain_principal_credential_membership_fk FOREIGN KEY
    (caller_scope_id, principal_id, actor_id)
    REFERENCES v2.memberships(scope_id, principal_id, actor_id),
  CONSTRAINT brain_principal_credential_grant_fk FOREIGN KEY
    (brain_scope_id, grant_id, grant_revision, grant_epoch)
    REFERENCES v2.grants(scope_id, grant_id, revision, revoke_epoch),
  CONSTRAINT brain_principal_credential_material CHECK (
    (status IN ('active','revocation_pending')
      AND cognee_user_id IS NOT NULL AND credential_ref IS NOT NULL
      AND credential_ref LIKE 'credref:%'
      AND lower(credential_ref::text) !~ '(jwt|password|passwd|secret|bearer|signing.?key)')
    OR (status = 'revoked' AND cognee_user_id IS NULL AND credential_ref IS NULL)
  ),
  CONSTRAINT brain_principal_credential_state_time CHECK (
    (status = 'active' AND revoked_at IS NULL) OR (status <> 'active' AND revoked_at IS NOT NULL)
  )
);
CREATE UNIQUE INDEX one_active_brain_principal_credential
  ON v2.brain_principal_credentials
    (environment_id, caller_scope_id, brain_scope_id, brain_id, principal_id)
  WHERE status = 'active';
CREATE UNIQUE INDEX one_brain_native_subject
  ON v2.brain_principal_credentials (cognee_user_id)
  WHERE cognee_user_id IS NOT NULL;
CREATE UNIQUE INDEX one_brain_credential_reference
  ON v2.brain_principal_credentials (credential_ref)
  WHERE credential_ref IS NOT NULL;

CREATE TABLE v2.brain_provider_events (
  event_id uuid PRIMARY KEY,
  idempotency_key v2.id NOT NULL,
  command_digest v2.digest NOT NULL,
  event_type text NOT NULL CHECK (event_type IN (
    'route_staged','source_registered','route_activated','route_revoked',
    'credential_provisioned','credential_revoke_requested','ticket_issued','ticket_consumed',
    'token_denied','reconciled'
  )),
  environment_id v2.id NOT NULL,
  caller_scope_id text NOT NULL,
  brain_scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  generation v2.counter NOT NULL,
  registration_locator v2.digest,
  CONSTRAINT brain_provider_event_registration CHECK ((event_type = 'source_registered') = (registration_locator IS NOT NULL)),
  FOREIGN KEY (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,registration_locator)
    REFERENCES v2.brain_source_registrations(environment_id,caller_scope_id,brain_scope_id,brain_id,generation,locator_digest),
  credential_epoch v2.counter,
  principal_id v2.id,
  actor_id v2.id,
  subject_ordinal v2.counter,
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  reason v2.id NOT NULL,
  correlation_id v2.id NOT NULL,
  grant_id v2.id,
  grant_revision v2.counter,
  grant_epoch v2.counter,
  policy_decision_id v2.digest REFERENCES v2.policy_decisions(decision_id),
  turn_goal_id v2.id,
  turn_workflow_id text,
  turn_run_id text,
  turn_activity_id text,
  turn_attempt integer,
  turn_participant_id v2.id,
  ticket_digest v2.digest,
  issuer_workload_id v2.id,
  ticket_expires_at timestamptz,
  ticket_consumed_at timestamptz,
  CONSTRAINT brain_provider_event_route_fk FOREIGN KEY
    (environment_id, caller_scope_id, brain_scope_id, brain_id, generation)
    REFERENCES v2.brain_route_generations
      (environment_id, caller_scope_id, brain_scope_id, brain_id, generation),
  CONSTRAINT brain_provider_event_membership_fk FOREIGN KEY
    (caller_scope_id, principal_id, actor_id)
    REFERENCES v2.memberships(scope_id, principal_id, actor_id),
  CONSTRAINT brain_provider_event_grant_ref CHECK (num_nonnulls(grant_id, grant_revision, grant_epoch) IN (0, 3)),
  CONSTRAINT brain_provider_event_subject_ref CHECK (num_nonnulls(principal_id, actor_id) IN (0, 2)),
  CONSTRAINT brain_provider_event_turn_ref CHECK (
    num_nonnulls(turn_goal_id, turn_workflow_id, turn_run_id, turn_activity_id, turn_attempt, turn_participant_id) IN (0, 6)
  ),
  CONSTRAINT brain_provider_event_ticket_ref CHECK (
    (event_type NOT IN ('ticket_issued','ticket_consumed')
      AND num_nonnulls(ticket_digest, issuer_workload_id, ticket_expires_at, ticket_consumed_at) = 0)
    OR (event_type = 'ticket_issued' AND num_nonnulls(ticket_digest, issuer_workload_id, ticket_expires_at) = 3
      AND ticket_consumed_at IS NULL AND ticket_expires_at > occurred_at)
    OR (event_type = 'ticket_consumed' AND num_nonnulls(ticket_digest, issuer_workload_id, ticket_expires_at, ticket_consumed_at) = 4
      AND ticket_consumed_at <= ticket_expires_at)
  ),
  CONSTRAINT brain_ticket_issue_lifetime CHECK (event_type <> 'ticket_issued'
    OR ticket_expires_at <= occurred_at + interval '5 minutes'),
  CONSTRAINT brain_provider_event_ticket_audit CHECK (
    event_type NOT IN ('ticket_issued','ticket_consumed')
    OR (num_nonnulls(principal_id,actor_id,credential_epoch,grant_id,grant_revision,grant_epoch,policy_decision_id) = 7
      AND num_nonnulls(turn_goal_id,turn_workflow_id,turn_run_id,turn_activity_id,turn_attempt,turn_participant_id) = 6
      AND length(turn_workflow_id) BETWEEN 1 AND 256 AND length(turn_run_id) BETWEEN 1 AND 256
      AND length(turn_activity_id) BETWEEN 1 AND 256 AND turn_attempt > 0)
  ),
  CONSTRAINT brain_provider_event_idempotency UNIQUE (environment_id, caller_scope_id, idempotency_key)
);
CREATE UNIQUE INDEX one_brain_ticket_issue ON v2.brain_provider_events (ticket_digest)
  WHERE event_type = 'ticket_issued';
CREATE UNIQUE INDEX one_brain_ticket_consume ON v2.brain_provider_events (ticket_digest)
  WHERE event_type = 'ticket_consumed';

ALTER TABLE v2.brain_route_generations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_route_generations FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_source_registrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_source_registrations FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_principal_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_principal_credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_provider_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_provider_events FORCE ROW LEVEL SECURITY;
REVOKE ALL ON v2.brain_route_generations FROM PUBLIC;
REVOKE ALL ON v2.brain_source_registrations FROM PUBLIC;
REVOKE ALL ON v2.brain_principal_credentials FROM PUBLIC;
REVOKE ALL ON v2.brain_provider_events FROM PUBLIC;

-- The definer roles have only the rows and verbs needed by their entry points.
CREATE POLICY brain_route_controller ON v2.brain_route_generations TO v2_registry_controller
  USING (true) WITH CHECK (true);
CREATE POLICY brain_registration_controller ON v2.brain_source_registrations TO v2_registry_controller
  USING (true) WITH CHECK (true);
CREATE POLICY brain_route_credential_lookup ON v2.brain_route_generations FOR SELECT TO v2_credential_provisioner
  USING (true);
CREATE POLICY brain_credential_controller ON v2.brain_principal_credentials TO v2_credential_provisioner
  USING (true) WITH CHECK (true);
CREATE POLICY brain_event_registry_append ON v2.brain_provider_events FOR INSERT TO v2_registry_controller
  WITH CHECK (event_type IN ('route_staged','source_registered','route_activated','route_revoked'));
CREATE POLICY brain_event_registry_lookup ON v2.brain_provider_events FOR SELECT TO v2_registry_controller
  USING (true);
CREATE POLICY brain_event_credential_append ON v2.brain_provider_events FOR INSERT TO v2_credential_provisioner
  WITH CHECK (event_type IN ('credential_provisioned','credential_revoke_requested','ticket_issued','ticket_consumed','token_denied','reconciled'));
CREATE POLICY brain_event_credential_lookup ON v2.brain_provider_events FOR SELECT TO v2_credential_provisioner
  USING (true);
CREATE POLICY brain_route_policy_lookup ON v2.brain_route_generations FOR SELECT TO v2_policy USING (true);
CREATE POLICY brain_registration_policy_lookup ON v2.brain_source_registrations FOR SELECT TO v2_policy USING (true);
CREATE POLICY brain_credential_policy_lookup ON v2.brain_principal_credentials FOR SELECT TO v2_policy USING (true);
CREATE POLICY brain_event_policy_lookup ON v2.brain_provider_events FOR SELECT TO v2_policy USING (true);

GRANT SELECT, INSERT, UPDATE ON v2.brain_route_generations TO v2_registry_controller;
GRANT SELECT, INSERT ON v2.brain_source_registrations TO v2_registry_controller;
GRANT SELECT, INSERT ON v2.brain_provider_events TO v2_registry_controller;
GRANT SELECT ON v2.brain_route_generations TO v2_credential_provisioner;
GRANT SELECT, INSERT, UPDATE ON v2.brain_principal_credentials TO v2_credential_provisioner;
GRANT SELECT, INSERT ON v2.brain_provider_events TO v2_credential_provisioner;
-- Reconcile an issued invocation with 0031 without exposing the outcome or its body to the provisioner.
CREATE POLICY brain_turn_record_registry_key ON v2.brain_turn_records FOR SELECT TO v2_policy
  USING (v2.owned(scope_id,'command') AND v2.setting('purpose') = 'access-control');
GRANT SELECT (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id)
  ON v2.brain_turn_records TO v2_policy;
CREATE FUNCTION v2.brain_ticket_turn_recorded(
  caller_scope text, goal_key text, workflow_key text, run_key text, activity_key text, attempt_key integer, participant_key text
) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.brain_turn_records t
    WHERE caller_scope = v2.selected_scope() AND v2.binding('command')
      AND (t.scope_id,t.goal_id,t.workflow_id,t.run_id,t.activity_id,t.attempt,t.participant_id) =
        (caller_scope,goal_key,workflow_key,run_key,activity_key,attempt_key,participant_key))
$$;
ALTER FUNCTION v2.brain_ticket_turn_recorded(text,text,text,text,text,integer,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_ticket_turn_recorded(text,text,text,text,text,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_ticket_turn_recorded(text,text,text,text,text,integer,text) TO v2_credential_provisioner;
GRANT SELECT ON v2.brain_route_generations, v2.brain_source_registrations,
  v2.brain_principal_credentials, v2.brain_provider_events TO v2_policy;

-- Writer context is authenticated by the existing broker before entering a registry-specific entry role.
CREATE FUNCTION v2.brain_registry_writer_authorized(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT target_environment = v2.setting('environment')
    AND caller_scope = v2.selected_scope()
    AND v2.setting('purpose') = 'access-control'
    AND v2.setting('role') IN ('owner','admin')
    AND v2.binding('command')
    AND split_part(caller_scope, '|', 4) <> ''
    AND split_part(target_brain_scope, '|', 1) <> 'personal_domain'
    AND split_part(caller_scope, '|', 2) = split_part(target_brain_scope, '|', 2)
    AND (target_brain_scope = caller_scope
      OR (split_part(target_brain_scope, '|', 3) = '' AND split_part(target_brain_scope, '|', 4) = ''))
    AND EXISTS (SELECT 1 FROM v2.brains b
      WHERE (b.scope_id, b.brain_id) = (target_brain_scope, target_brain))
$$;
ALTER FUNCTION v2.brain_registry_writer_authorized(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_writer_authorized(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_writer_authorized(text,text,text,text)
  TO v2_registry_controller, v2_credential_provisioner;

CREATE FUNCTION v2.brain_registry_reason_grant(target_brain_scope text, target_brain text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.live_grant(target_brain_scope, NULL, NULL, NULL,
    v2.setting('actor'), v2.setting('principal'), v2.selected_scope(),
    'brain', target_brain, 'read', 'reason')
$$;
ALTER FUNCTION v2.brain_registry_reason_grant(text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_reason_grant(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_reason_grant(text,text) TO v2_registry_controller;

CREATE FUNCTION v2.brain_registry_scope_authorized(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT target_environment = v2.setting('environment')
    AND caller_scope = v2.selected_scope()
    AND v2.setting('purpose') = 'reason' AND v2.setting('action') = 'read'
    AND v2.binding('read')
    AND split_part(caller_scope, '|', 4) <> ''
    AND split_part(target_brain_scope, '|', 1) <> 'personal_domain'
    AND split_part(caller_scope, '|', 2) = split_part(target_brain_scope, '|', 2)
    AND (target_brain_scope = caller_scope
      OR (split_part(target_brain_scope, '|', 3) = '' AND split_part(target_brain_scope, '|', 4) = ''))
    AND v2.brain_registry_reason_grant(target_brain_scope, target_brain)
$$;
ALTER FUNCTION v2.brain_registry_scope_authorized(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_scope_authorized(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_scope_authorized(text,text,text,text) TO v2_app;

CREATE FUNCTION v2.brain_route_generation_visible(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text, target_generation bigint
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.brain_registry_scope_authorized(target_environment, caller_scope, target_brain_scope, target_brain)
    AND EXISTS (SELECT 1 FROM v2.brain_route_generations r
      WHERE (r.environment_id, r.caller_scope_id, r.brain_scope_id, r.brain_id, r.generation) =
        (target_environment, caller_scope, target_brain_scope, target_brain, target_generation)
        AND r.status = 'active' AND r.attestation_expires_at > statement_timestamp())
$$;
ALTER FUNCTION v2.brain_route_generation_visible(text,text,text,text,bigint) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_route_generation_visible(text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_route_generation_visible(text,text,text,text,bigint) TO v2_app;

CREATE FUNCTION v2.brain_source_registration_visible(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text,
  target_generation bigint, target_locator text
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM v2.brain_source_registrations r
    WHERE (r.environment_id, r.caller_scope_id, r.brain_scope_id, r.brain_id, r.generation, r.locator_digest) =
      (target_environment, caller_scope, target_brain_scope, target_brain, target_generation, target_locator)
      AND v2.brain_route_generation_visible(target_environment, caller_scope, target_brain_scope, target_brain, target_generation)
      AND v2.can_source(r.brain_scope_id, r.brain_id, r.source_id, r.source_acl_revision)
      AND EXISTS (SELECT 1 FROM v2.sources source_head
        WHERE (source_head.scope_id,source_head.brain_id,source_head.source_id,source_head.source_revision,source_head.acl_revision) =
          (r.brain_scope_id,r.brain_id,r.source_id,r.source_revision,r.source_acl_revision))
      AND EXISTS (SELECT 1 FROM v2.documents d
        WHERE (d.scope_id,d.brain_id,d.document_id,d.source_id,d.source_revision,d.source_acl_revision) =
          (r.brain_scope_id,r.brain_id,r.document_id,r.source_id,r.source_revision,r.source_acl_revision))
      AND v2.can_document(r.brain_scope_id, r.brain_id, r.document_id, r.document_revision, r.document_digest)
      AND v2.can_artifact(r.brain_scope_id, r.brain_id, r.evidence_id, r.evidence_revision)
  )
$$;
ALTER FUNCTION v2.brain_source_registration_visible(text,text,text,text,bigint,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_source_registration_visible(text,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_source_registration_visible(text,text,text,text,bigint,text) TO v2_app;

CREATE FUNCTION v2.brain_registry_target_cohort_authorized(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text, target_generation bigint,
  target_principal text, target_actor text, target_grant text, target_grant_revision bigint, target_grant_epoch bigint,
  checked_at timestamptz DEFAULT statement_timestamp()
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.memberships membership
      WHERE (membership.scope_id,membership.principal_id,membership.actor_id, membership.active) =
        (caller_scope,target_principal,target_actor,true))
    AND v2.live_grant(target_brain_scope,target_grant,target_grant_revision,target_grant_epoch,
      target_actor,target_principal,caller_scope,'brain',target_brain,'read','reason')
    -- live_grant validates the chain at statement start. The leaf expires no later than its ancestors.
    -- Writers can wait on the route lock, so also test the pinned leaf and cohort deadlines at use time.
    AND EXISTS (SELECT 1 FROM v2.grants leaf WHERE
      (leaf.scope_id,leaf.grant_id,leaf.revision,leaf.revoke_epoch) =
        (target_brain_scope,target_grant,target_grant_revision,target_grant_epoch)
      AND leaf.expires_at > checked_at)
    AND EXISTS (SELECT 1 FROM v2.brain_route_generations route
      WHERE (route.environment_id,route.caller_scope_id,route.brain_scope_id,route.brain_id,route.generation,route.status) =
        (target_environment,caller_scope,target_brain_scope,target_brain,target_generation,'active')
        AND route.attestation_expires_at > checked_at
        AND (SELECT count(*) FROM v2.brain_source_registrations registration
          WHERE (registration.environment_id,registration.caller_scope_id,registration.brain_scope_id,
            registration.brain_id,registration.generation) =
            (target_environment,caller_scope,target_brain_scope,target_brain,target_generation)) = route.expected_source_count
        AND NOT EXISTS (SELECT 1 FROM v2.brain_source_registrations registration
          LEFT JOIN v2.sources source_head ON
            (source_head.scope_id,source_head.brain_id,source_head.source_id) =
            (registration.brain_scope_id,registration.brain_id,registration.source_id)
          LEFT JOIN v2.documents document_head ON
            (document_head.scope_id,document_head.brain_id,document_head.document_id) =
            (registration.brain_scope_id,registration.brain_id,registration.document_id)
          WHERE (registration.environment_id,registration.caller_scope_id,registration.brain_scope_id,
            registration.brain_id,registration.generation) =
            (target_environment,caller_scope,target_brain_scope,target_brain,target_generation)
            AND ((source_head.source_revision,source_head.acl_revision) IS DISTINCT FROM
                (registration.source_revision,registration.source_acl_revision)
              OR (document_head.document_revision,document_head.document_digest) IS DISTINCT FROM
                (registration.document_revision,registration.document_digest)
              OR (document_head.source_id,document_head.source_revision,document_head.source_acl_revision)
                IS DISTINCT FROM (registration.source_id,registration.source_revision,registration.source_acl_revision)
              OR EXISTS (SELECT 1 FROM v2.denials dead WHERE
                (dead.scope_id,dead.kind,dead.brain_id,dead.target_id) =
                (registration.brain_scope_id,'tombstone_document',registration.brain_id,registration.document_id))
              OR document_head.expires_at <= checked_at
              OR NOT EXISTS (SELECT 1 FROM v2.source_acl source_access WHERE
                (source_access.scope_id,source_access.brain_id,source_access.source_id,source_access.grantee_scope,
                  source_access.principal_id,source_access.actor_id,source_access.acl_revision) =
                (registration.brain_scope_id,registration.brain_id,registration.source_id,caller_scope,
                  target_principal,target_actor,registration.source_acl_revision))
              OR NOT EXISTS (SELECT 1 FROM v2.document_acl document_access WHERE
                (document_access.scope_id,document_access.brain_id,document_access.document_id,document_access.grantee_scope,
                  document_access.principal_id,document_access.actor_id,document_access.acl_revision) =
                (registration.brain_scope_id,registration.brain_id,registration.document_id,caller_scope,
                  target_principal,target_actor,document_head.acl_revision))
              OR NOT EXISTS (SELECT 1 FROM v2.artifact_documents lineage WHERE
                (lineage.scope_id,lineage.brain_id,lineage.evidence_id,lineage.revision,
                  lineage.document_scope_id,lineage.document_brain_id,lineage.document_id,lineage.source_revision,
                  lineage.document_digest,lineage.document_revision) =
                (registration.brain_scope_id,registration.brain_id,registration.evidence_id,
                  registration.evidence_revision,registration.brain_scope_id,registration.brain_id,
                  registration.document_id,registration.source_revision,registration.document_digest,
                  registration.document_revision))
              OR EXISTS (SELECT 1 FROM v2.artifact_documents lineage
                LEFT JOIN v2.documents contributor ON
                  (contributor.scope_id,contributor.brain_id,contributor.document_id) =
                  (lineage.document_scope_id,lineage.document_brain_id,lineage.document_id)
                LEFT JOIN v2.sources contributor_source ON
                  (contributor_source.scope_id,contributor_source.brain_id,contributor_source.source_id,contributor_source.source_revision) =
                  (contributor.scope_id,contributor.brain_id,contributor.source_id,contributor.source_revision)
                WHERE (lineage.scope_id,lineage.brain_id,lineage.evidence_id,lineage.revision) =
                  (registration.brain_scope_id,registration.brain_id,registration.evidence_id,
                    registration.evidence_revision)
                  -- The exact primary lineage row, source pin and both ACLs are checked above.
                  AND (lineage.document_scope_id,lineage.document_brain_id,lineage.document_id)
                    <> (registration.brain_scope_id,registration.brain_id,registration.document_id)
                  AND (EXISTS (SELECT 1 FROM v2.denials dead WHERE
                      (dead.scope_id,dead.kind,dead.brain_id,dead.target_id) =
                      (lineage.document_scope_id,'tombstone_document',lineage.document_brain_id,lineage.document_id))
                    OR contributor_source.source_id IS NULL
                    OR (contributor.document_revision,contributor.document_digest,contributor.source_revision,
                      contributor.source_acl_revision) IS DISTINCT FROM
                    (lineage.document_revision,lineage.document_digest,lineage.source_revision,contributor_source.acl_revision)
                    OR contributor.expires_at <= checked_at
                    OR NOT EXISTS (SELECT 1 FROM v2.source_acl source_access WHERE
                      (source_access.scope_id,source_access.brain_id,source_access.source_id,source_access.grantee_scope,
                        source_access.principal_id,source_access.actor_id,source_access.acl_revision) =
                      (contributor.scope_id,contributor.brain_id,contributor.source_id,caller_scope,
                        target_principal,target_actor,contributor.source_acl_revision))
                    OR NOT EXISTS (SELECT 1 FROM v2.document_acl document_access WHERE
                      (document_access.scope_id,document_access.brain_id,document_access.document_id,
                        document_access.grantee_scope,document_access.principal_id,document_access.actor_id,
                        document_access.acl_revision) =
                      (contributor.scope_id,contributor.brain_id,contributor.document_id,caller_scope,
                        target_principal,target_actor,contributor.acl_revision))))))
  )
$$;
ALTER FUNCTION v2.brain_registry_target_cohort_authorized(text,text,text,text,bigint,text,text,text,bigint,bigint,timestamptz)
  OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_target_cohort_authorized(text,text,text,text,bigint,text,text,text,bigint,bigint,timestamptz)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_target_cohort_authorized(text,text,text,text,bigint,text,text,text,bigint,bigint,timestamptz)
  TO v2_credential_provisioner;

CREATE FUNCTION v2.brain_principal_credential_visible(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text, target_generation bigint,
  target_principal text, target_actor text, effective timestamptz, target_grant text,
  target_grant_revision bigint, target_grant_epoch bigint
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT target_principal = v2.setting('principal') AND target_actor = v2.setting('actor')
    AND effective <= statement_timestamp()
    AND v2.brain_route_generation_visible(target_environment,caller_scope,target_brain_scope,target_brain,target_generation)
    AND v2.brain_registry_target_cohort_authorized(target_environment,caller_scope,target_brain_scope,target_brain,
      target_generation,target_principal,target_actor,target_grant,target_grant_revision,target_grant_epoch)
$$;
ALTER FUNCTION v2.brain_principal_credential_visible(text,text,text,text,bigint,text,text,timestamptz,text,bigint,bigint)
  OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_principal_credential_visible(text,text,text,text,bigint,text,text,timestamptz,text,bigint,bigint)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_principal_credential_visible(text,text,text,text,bigint,text,text,timestamptz,text,bigint,bigint)
  TO v2_app;

CREATE POLICY brain_route_runtime_read ON v2.brain_route_generations FOR SELECT TO v2_app USING (
  v2.brain_route_generation_visible(environment_id, caller_scope_id, brain_scope_id, brain_id, generation)
);
CREATE POLICY brain_registration_runtime_read ON v2.brain_source_registrations FOR SELECT TO v2_app USING (
  v2.brain_source_registration_visible(
    environment_id, caller_scope_id, brain_scope_id, brain_id, generation, locator_digest)
);
CREATE POLICY brain_credential_runtime_read ON v2.brain_principal_credentials FOR SELECT TO v2_app USING (
  status = 'active' AND v2.brain_principal_credential_visible(environment_id,caller_scope_id,brain_scope_id,brain_id,
    generation,principal_id,actor_id,effective_at,grant_id,grant_revision,grant_epoch)
);
CREATE POLICY brain_event_runtime_read ON v2.brain_provider_events FOR SELECT TO v2_app USING (
  v2.setting('role') IN ('owner','admin')
  AND v2.brain_registry_scope_authorized(environment_id, caller_scope_id, brain_scope_id, brain_id)
);
CREATE POLICY brain_event_audit_read ON v2.brain_provider_events FOR SELECT TO v2_registry_audit USING (
  environment_id = v2.setting('environment') AND caller_scope_id = v2.selected_scope()
  AND v2.binding('goal_read')
);
GRANT SELECT ON v2.brain_route_generations, v2.brain_source_registrations,
  v2.brain_provider_events TO v2_app;
GRANT SELECT (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance,principal_id,actor_id,
  credential_epoch,grant_id,grant_revision,grant_epoch,status,effective_at,revoked_at,provision_command_id,
  provision_command_digest) ON v2.brain_principal_credentials TO v2_app;
GRANT SELECT ON v2.brain_provider_events TO v2_registry_audit;

CREATE FUNCTION v2.brain_registry_replayed(
  command_key text, expected_digest text, expected_type text, target_environment text,
  caller_scope text, target_brain_scope text, target_brain text, target_generation bigint,
  target_epoch bigint DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE prior v2.brain_provider_events%ROWTYPE;
BEGIN
  SELECT * INTO prior FROM v2.brain_provider_events
    WHERE (environment_id,caller_scope_id,idempotency_key) = (target_environment,caller_scope,command_key);
  IF NOT FOUND THEN RETURN false; END IF;
  IF (prior.command_digest, prior.event_type, prior.environment_id, prior.caller_scope_id,
      prior.brain_scope_id, prior.brain_id, prior.generation, prior.credential_epoch)
      IS DISTINCT FROM
     (expected_digest, expected_type, target_environment, caller_scope,
      target_brain_scope, target_brain, target_generation, target_epoch) THEN
    RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE = '23505';
  END IF;
  RETURN true;
END
$$;
ALTER FUNCTION v2.brain_registry_replayed(text,text,text,text,text,text,text,bigint,bigint) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registry_replayed(text,text,text,text,text,text,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registry_replayed(text,text,text,text,text,text,text,bigint,bigint)
  TO v2_registry_controller, v2_credential_provisioner;

-- Activation checks every current source/document and every protected artifact contributor for the bound cohort.
CREATE FUNCTION v2.brain_registration_set_ready(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text, target_generation bigint
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM v2.brain_route_generations route
    WHERE (route.environment_id, route.caller_scope_id, route.brain_scope_id, route.brain_id, route.generation) =
      (target_environment, caller_scope, target_brain_scope, target_brain, target_generation)
      AND route.status = 'staged' AND route.attestation_expires_at > statement_timestamp()
      AND NOT EXISTS (SELECT 1 FROM v2.brain_principal_credentials held
        WHERE (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id) =
          (target_environment,caller_scope,target_brain_scope,target_brain)
          AND held.generation <> target_generation AND held.status = 'active')
      AND (SELECT count(*) FROM v2.brain_source_registrations r
        WHERE (r.environment_id, r.caller_scope_id, r.brain_scope_id, r.brain_id, r.generation) =
          (target_environment, caller_scope, target_brain_scope, target_brain, target_generation)) = route.expected_source_count
      AND NOT EXISTS (
        SELECT 1 FROM v2.brain_source_registrations r
        LEFT JOIN v2.sources s ON
          (s.scope_id,s.brain_id,s.source_id,s.source_revision,s.acl_revision) =
          (r.brain_scope_id,r.brain_id,r.source_id,r.source_revision,r.source_acl_revision)
        LEFT JOIN v2.documents d ON
          (d.scope_id,d.brain_id,d.document_id,d.document_revision,d.document_digest) =
          (r.brain_scope_id,r.brain_id,r.document_id,r.document_revision,r.document_digest)
        WHERE (r.environment_id, r.caller_scope_id, r.brain_scope_id, r.brain_id, r.generation) =
          (target_environment, caller_scope, target_brain_scope, target_brain, target_generation)
          AND (s.source_id IS NULL OR d.document_id IS NULL
            OR d.source_id IS DISTINCT FROM r.source_id
            OR d.expires_at <= statement_timestamp()
            OR NOT EXISTS (SELECT 1 FROM v2.artifact_documents lineage
              WHERE (lineage.scope_id,lineage.brain_id,lineage.evidence_id,lineage.revision,
                lineage.document_scope_id,lineage.document_brain_id,lineage.document_id,lineage.source_revision,
                lineage.document_digest,lineage.document_revision) =
                (r.brain_scope_id,r.brain_id,r.evidence_id,r.evidence_revision,
                  r.brain_scope_id,r.brain_id,r.document_id,r.source_revision,r.document_digest,r.document_revision))
            OR NOT EXISTS (SELECT 1 FROM v2.source_acl a WHERE
              (a.scope_id,a.brain_id,a.source_id,a.grantee_scope,a.principal_id,a.actor_id,a.acl_revision) =
              (r.brain_scope_id,r.brain_id,r.source_id,caller_scope,v2.setting('principal'),v2.setting('actor'),r.source_acl_revision))
            OR NOT EXISTS (SELECT 1 FROM v2.document_acl a WHERE
              (a.scope_id,a.brain_id,a.document_id,a.grantee_scope,a.principal_id,a.actor_id,a.acl_revision) =
              (r.brain_scope_id,r.brain_id,r.document_id,caller_scope,v2.setting('principal'),v2.setting('actor'),d.acl_revision))
            OR EXISTS (SELECT 1 FROM v2.denials dead
              WHERE (dead.scope_id,dead.kind,dead.brain_id,dead.target_id) =
                (r.brain_scope_id,'tombstone_document',r.brain_id,r.document_id))
            OR EXISTS (
              SELECT 1 FROM v2.artifact_documents lineage
              LEFT JOIN v2.documents contributor ON
                (contributor.scope_id,contributor.brain_id,contributor.document_id) =
                (lineage.document_scope_id,lineage.document_brain_id,lineage.document_id)
              LEFT JOIN v2.sources contributor_source ON
                (contributor_source.scope_id,contributor_source.brain_id,contributor_source.source_id,
                  contributor_source.source_revision) =
                (contributor.scope_id,contributor.brain_id,contributor.source_id,contributor.source_revision)
              WHERE (lineage.scope_id,lineage.brain_id,lineage.evidence_id,lineage.revision) =
                (r.brain_scope_id,r.brain_id,r.evidence_id,r.evidence_revision)
                AND (contributor.document_id IS NULL OR contributor_source.source_id IS NULL
                  OR contributor.expires_at <= statement_timestamp()
                  OR contributor.source_acl_revision IS DISTINCT FROM contributor_source.acl_revision
                  OR (contributor.document_revision,contributor.document_digest,contributor.source_revision) IS DISTINCT FROM
                    (lineage.document_revision,lineage.document_digest,lineage.source_revision)
                  OR NOT EXISTS (SELECT 1 FROM v2.source_acl a WHERE
                    (a.scope_id,a.brain_id,a.source_id,a.grantee_scope,a.principal_id,a.actor_id,a.acl_revision) =
                    (contributor.scope_id,contributor.brain_id,contributor.source_id,caller_scope,
                      v2.setting('principal'),v2.setting('actor'),contributor.source_acl_revision))
                  OR NOT EXISTS (SELECT 1 FROM v2.document_acl a WHERE
                    (a.scope_id,a.brain_id,a.document_id,a.grantee_scope,a.principal_id,a.actor_id,a.acl_revision) =
                    (contributor.scope_id,contributor.brain_id,contributor.document_id,caller_scope,
                      v2.setting('principal'),v2.setting('actor'),contributor.acl_revision))
                  OR EXISTS (SELECT 1 FROM v2.denials dead WHERE
                    (dead.scope_id,dead.kind,dead.brain_id,dead.target_id) =
                    (contributor.scope_id,'tombstone_document',contributor.brain_id,contributor.document_id)))
            ))
      )
  )
$$;
ALTER FUNCTION v2.brain_registration_set_ready(text,text,text,text,bigint) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_registration_set_ready(text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_registration_set_ready(text,text,text,text,bigint) TO v2_registry_controller;

CREATE FUNCTION v2.stage_brain_route_generation(route jsonb, expected_previous_generation bigint, command jsonb)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE env text := route->>'environmentId'; caller text := route->>'callerScopeId';
  brain_scope text := route->>'brainScopeId'; brain text := route->>'brainId';
  gen bigint := (route->>'generation')::bigint; command_id text := command->>'commandId';
  command_digest text := command->>'digest'; existing v2.brain_route_generations%ROWTYPE;
BEGIN
  IF route - ARRAY['environmentId','callerScopeId','brainScopeId','brainId','generation','providerInstance',
      'endpointId','datasetId','manifest','manifestDigest','servedOpenApiSha256','searchModes','maxResults',
      'expectedSourceCount','attestedAt','attestationExpiresAt','probeAttestation'] <> '{}'::jsonb
      OR command - ARRAY['eventId','commandId','digest','correlationId'] <> '{}'::jsonb
      OR v2.brain_registry_safe_json(route) IS NOT TRUE OR v2.brain_registry_safe_json(command) IS NOT TRUE
      OR v2.brain_registry_writer_authorized(env, caller, brain_scope, brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain), 0));
  IF v2.brain_registry_replayed(command_id, command_digest, 'route_staged', env, caller, brain_scope, brain, gen) THEN
    SELECT * INTO existing FROM v2.brain_route_generations WHERE
      (environment_id,caller_scope_id,brain_scope_id,brain_id,generation) = (env,caller,brain_scope,brain,gen);
    IF (existing.provider_instance,existing.endpoint_id,existing.dataset_id,existing.manifest,
        existing.manifest_digest,existing.served_openapi_sha256,existing.search_modes,existing.max_results,
        existing.expected_source_count,existing.attested_at,existing.attestation_expires_at,existing.probe_attestation)
        IS DISTINCT FROM
       (route->>'providerInstance',route->>'endpointId',(route->>'datasetId')::uuid,route->'manifest',
        route->>'manifestDigest',route->>'servedOpenApiSha256',ARRAY(SELECT jsonb_array_elements_text(route->'searchModes')),
        (route->>'maxResults')::integer,(route->>'expectedSourceCount')::bigint,
        (route->>'attestedAt')::timestamptz,(route->>'attestationExpiresAt')::timestamptz,route->'probeAttestation') THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE = '23505';
    END IF;
    RETURN gen;
  END IF;
  IF COALESCE((SELECT max(generation) FROM v2.brain_route_generations
      WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id) = (env,caller,brain_scope,brain)), 0)
      IS DISTINCT FROM expected_previous_generation OR gen IS DISTINCT FROM expected_previous_generation + 1 THEN
    RAISE EXCEPTION 'brain_registry_generation_conflict' USING ERRCODE = '40001';
  END IF;
  INSERT INTO v2.brain_route_generations
    (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance,endpoint_id,dataset_id,
      manifest,manifest_digest,served_openapi_sha256,search_modes,max_results,expected_source_count,
      attested_at,attestation_expires_at,probe_attestation,status,stage_command_id,stage_command_digest)
  VALUES (env,caller,brain_scope,brain,gen,route->>'providerInstance',route->>'endpointId',(route->>'datasetId')::uuid,
    route->'manifest',route->>'manifestDigest',route->>'servedOpenApiSha256',
    ARRAY(SELECT jsonb_array_elements_text(route->'searchModes')),(route->>'maxResults')::integer,
    (route->>'expectedSourceCount')::bigint,(route->>'attestedAt')::timestamptz,
    (route->>'attestationExpiresAt')::timestamptz,route->'probeAttestation','staged',command_id,command_digest);
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,principal_id,actor_id,reason,correlation_id)
  VALUES ((command->>'eventId')::uuid,command_id,command_digest,'route_staged',env,caller,brain_scope,brain,gen,
    v2.setting('principal'),v2.setting('actor'),'route_stage',command->>'correlationId');
  RETURN gen;
END
$$;
ALTER FUNCTION v2.stage_brain_route_generation(jsonb,bigint,jsonb) OWNER TO v2_registry_controller;
REVOKE ALL ON FUNCTION v2.stage_brain_route_generation(jsonb,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.stage_brain_route_generation(jsonb,bigint,jsonb) TO v2_registry_route_writer;

CREATE FUNCTION v2.register_brain_source(registration jsonb, command jsonb)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE env text := registration->>'environmentId'; caller text := registration->>'callerScopeId';
  brain_scope text := registration->>'brainScopeId'; brain text := registration->>'brainId';
  gen bigint := (registration->>'generation')::bigint; command_id text := command->>'commandId';
  command_digest text := command->>'digest'; locator text := registration->>'locatorDigest';
BEGIN
  IF registration - ARRAY['environmentId','callerScopeId','brainScopeId','brainId','generation','datasetId',
      'locatorDigest','sourceId','sourceRevision','sourceAclRevision','documentId','documentRevision','documentDigest',
      'evidenceId','evidenceRevision','evidenceDigest','scopedEvidence','provenanceDigest','use','spanStart','spanEnd',
      'passageDigest','chunkId','providerDocumentId','chunkIndex'] <> '{}'::jsonb
      OR command - ARRAY['eventId','commandId','digest','correlationId'] <> '{}'::jsonb
      OR v2.brain_registry_safe_json(registration) IS NOT TRUE OR v2.brain_registry_safe_json(command) IS NOT TRUE
      OR v2.brain_registry_writer_authorized(env, caller, brain_scope, brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain), 0));
  IF v2.brain_registry_replayed(command_id, command_digest, 'source_registered', env, caller, brain_scope, brain, gen) THEN
    IF NOT EXISTS (SELECT 1 FROM v2.brain_provider_events e WHERE
        (e.environment_id,e.caller_scope_id,e.idempotency_key,e.registration_locator) = (env,caller,command_id,locator))
      OR NOT EXISTS (SELECT 1 FROM v2.brain_source_registrations r WHERE
        (r.environment_id,r.caller_scope_id,r.brain_scope_id,r.brain_id,r.generation,r.locator_digest) =
        (env,caller,brain_scope,brain,gen,locator)
        AND (r.dataset_id,r.source_id,r.source_revision,r.source_acl_revision,r.document_id,r.document_revision,
          r.document_digest,r.evidence_id,r.evidence_revision,r.evidence_digest,r.scoped_evidence,r.provenance_digest,
          r.use,r.span_start,r.span_end,r.passage_digest,r.chunk_id,r.provider_document_id,r.chunk_index) =
          ((registration->>'datasetId')::uuid,registration->>'sourceId',registration->>'sourceRevision',
            (registration->>'sourceAclRevision')::bigint,registration->>'documentId',
            (registration->>'documentRevision')::bigint,registration->>'documentDigest',registration->>'evidenceId',
            (registration->>'evidenceRevision')::bigint,registration->>'evidenceDigest',registration->'scopedEvidence',
            registration->>'provenanceDigest',registration->>'use',(registration->>'spanStart')::bigint,
            (registration->>'spanEnd')::bigint,registration->>'passageDigest',(registration->>'chunkId')::uuid,
            (registration->>'providerDocumentId')::uuid,(registration->>'chunkIndex')::integer)) THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE = '23505';
    END IF;
    RETURN locator;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.brain_route_generations WHERE
      (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,status,dataset_id) =
      (env,caller,brain_scope,brain,gen,'staged',(registration->>'datasetId')::uuid)) THEN
    RAISE EXCEPTION 'brain_registry_route_not_staged' USING ERRCODE = '55000';
  END IF;
  INSERT INTO v2.brain_source_registrations
    (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,dataset_id,locator_digest,
      source_id,source_revision,source_acl_revision,document_id,document_revision,document_digest,
      evidence_id,evidence_revision,evidence_digest,scoped_evidence,provenance_digest,use,span_start,span_end,
      passage_digest,chunk_id,provider_document_id,chunk_index)
  VALUES (env,caller,brain_scope,brain,gen,(registration->>'datasetId')::uuid,locator,
    registration->>'sourceId',registration->>'sourceRevision',(registration->>'sourceAclRevision')::bigint,
    registration->>'documentId',(registration->>'documentRevision')::bigint,registration->>'documentDigest',
    registration->>'evidenceId',(registration->>'evidenceRevision')::bigint,registration->>'evidenceDigest',
    registration->'scopedEvidence',registration->>'provenanceDigest',registration->>'use',
    (registration->>'spanStart')::bigint,(registration->>'spanEnd')::bigint,registration->>'passageDigest',
    (registration->>'chunkId')::uuid,(registration->>'providerDocumentId')::uuid,(registration->>'chunkIndex')::integer);
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,principal_id,actor_id,reason,correlation_id,registration_locator)
  VALUES ((command->>'eventId')::uuid,command_id,command_digest,'source_registered',env,caller,brain_scope,brain,gen,
    v2.setting('principal'),v2.setting('actor'),'source_registration',command->>'correlationId',locator);
  RETURN locator;
END
$$;
ALTER FUNCTION v2.register_brain_source(jsonb,jsonb) OWNER TO v2_registry_controller;
REVOKE ALL ON FUNCTION v2.register_brain_source(jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.register_brain_source(jsonb,jsonb) TO v2_registry_route_writer;

CREATE FUNCTION v2.activate_brain_route_generation(binding jsonb, expected_active_generation bigint, command jsonb)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE env text := binding->>'environmentId'; caller text := binding->>'callerScopeId';
  brain_scope text := binding->>'brainScopeId'; brain text := binding->>'brainId';
  gen bigint := (binding->>'generation')::bigint; command_id text := command->>'commandId';
  command_digest text := command->>'digest'; current_active bigint;
BEGIN
  IF binding - ARRAY['environmentId','callerScopeId','brainScopeId','brainId','generation'] <> '{}'::jsonb
      OR command - ARRAY['eventId','commandId','digest','correlationId','observedManifestDigest'] <> '{}'::jsonb
      OR v2.brain_registry_safe_json(binding) IS NOT TRUE OR v2.brain_registry_safe_json(command) IS NOT TRUE
      OR v2.brain_registry_writer_authorized(env, caller, brain_scope, brain) IS NOT TRUE
      OR v2.brain_registry_reason_grant(brain_scope, brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_activation_not_authorized' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain), 0));
  IF NOT EXISTS (SELECT 1 FROM v2.brain_route_generations staged
    WHERE (staged.environment_id,staged.caller_scope_id,staged.brain_scope_id,staged.brain_id,staged.generation,
      to_jsonb(staged.manifest_digest)) = (env,caller,brain_scope,brain,gen,command->'observedManifestDigest')) THEN
    RAISE EXCEPTION 'brain_registry_manifest_conflict' USING ERRCODE = '40001';
  END IF;
  IF v2.brain_registry_replayed(command_id, command_digest, 'route_activated', env, caller, brain_scope, brain, gen) THEN
    RETURN gen;
  END IF;
  SELECT generation INTO current_active FROM v2.brain_route_generations WHERE
    (environment_id,caller_scope_id,brain_scope_id,brain_id,status) = (env,caller,brain_scope,brain,'active');
  IF COALESCE(current_active, 0) IS DISTINCT FROM expected_active_generation
      OR EXISTS (SELECT 1 FROM v2.brain_route_generations historical
        WHERE (historical.environment_id,historical.caller_scope_id,historical.brain_scope_id,historical.brain_id) =
          (env,caller,brain_scope,brain) AND historical.activated_at IS NOT NULL AND historical.generation >= gen)
      OR v2.brain_registration_set_ready(env,caller,brain_scope,brain,gen) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_activation_conflict' USING ERRCODE = '40001';
  END IF;
  IF current_active IS NOT NULL THEN
    UPDATE v2.brain_route_generations SET status='quiesced'
    WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,status) =
      (env,caller,brain_scope,brain,current_active,'active');
  END IF;
  UPDATE v2.brain_route_generations SET status='active',activated_at=clock_timestamp()
  WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,status) =
    (env,caller,brain_scope,brain,gen,'staged');
  IF NOT FOUND THEN RAISE EXCEPTION 'brain_registry_route_not_staged' USING ERRCODE = '55000'; END IF;
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,principal_id,actor_id,reason,correlation_id)
  VALUES ((command->>'eventId')::uuid,command_id,command_digest,'route_activated',env,caller,brain_scope,brain,gen,
    v2.setting('principal'),v2.setting('actor'),'route_activation',command->>'correlationId');
  RETURN gen;
END
$$;
ALTER FUNCTION v2.activate_brain_route_generation(jsonb,bigint,jsonb) OWNER TO v2_registry_controller;
REVOKE ALL ON FUNCTION v2.activate_brain_route_generation(jsonb,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.activate_brain_route_generation(jsonb,bigint,jsonb) TO v2_registry_route_writer;

-- Credentials stay owned by v2_credential_provisioner: route revoke reaches them only through this narrow
-- definer, executable by the route controller alone, which can only move active mappings to revocation_pending.
CREATE FUNCTION v2.brain_route_close_credentials(
  target_environment text, caller_scope text, target_brain_scope text, target_brain text, target_generation bigint
) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  UPDATE v2.brain_principal_credentials SET status='revocation_pending',revoked_at=clock_timestamp()
  WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,status) =
    (target_environment,caller_scope,target_brain_scope,target_brain,target_generation,'active')
$$;
ALTER FUNCTION v2.brain_route_close_credentials(text,text,text,text,bigint) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.brain_route_close_credentials(text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_route_close_credentials(text,text,text,text,bigint) TO v2_registry_controller;

CREATE FUNCTION v2.revoke_brain_route_generation(binding jsonb, expected_status text, command jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE env text := binding->>'environmentId'; caller text := binding->>'callerScopeId';
  brain_scope text := binding->>'brainScopeId'; brain text := binding->>'brainId';
  gen bigint := (binding->>'generation')::bigint; command_id text := command->>'commandId';
  command_digest text := command->>'digest';
BEGIN
  IF binding - ARRAY['environmentId','callerScopeId','brainScopeId','brainId','generation'] <> '{}'::jsonb
      OR command - ARRAY['eventId','commandId','digest','correlationId','reason'] <> '{}'::jsonb
      OR expected_status NOT IN ('staged','active','quiesced')
      OR v2.brain_registry_safe_json(binding) IS NOT TRUE OR v2.brain_registry_safe_json(command) IS NOT TRUE
      OR v2.brain_registry_writer_authorized(env, caller, brain_scope, brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain), 0));
  IF v2.brain_registry_replayed(command_id, command_digest, 'route_revoked', env, caller, brain_scope, brain, gen) THEN
    RETURN;
  END IF;
  UPDATE v2.brain_route_generations SET status='revoked',revoked_at=clock_timestamp()
  WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,status) =
    (env,caller,brain_scope,brain,gen,expected_status);
  IF NOT FOUND THEN RAISE EXCEPTION 'brain_registry_revoke_conflict' USING ERRCODE = '40001'; END IF;
  PERFORM v2.brain_route_close_credentials(env,caller,brain_scope,brain,gen);
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,principal_id,actor_id,reason,correlation_id)
  VALUES ((command->>'eventId')::uuid,command_id,command_digest,'route_revoked',env,caller,brain_scope,brain,gen,
    v2.setting('principal'),v2.setting('actor'),command->>'reason',command->>'correlationId');
END
$$;
ALTER FUNCTION v2.revoke_brain_route_generation(jsonb,text,jsonb) OWNER TO v2_registry_controller;
REVOKE ALL ON FUNCTION v2.revoke_brain_route_generation(jsonb,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.revoke_brain_route_generation(jsonb,text,jsonb) TO v2_registry_route_writer;

CREATE FUNCTION v2.advance_brain_credential_epoch(
  binding jsonb, expected_epoch bigint, credential jsonb, command jsonb
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE env text := binding->>'environmentId'; caller text := binding->>'callerScopeId';
  brain_scope text := binding->>'brainScopeId'; brain text := binding->>'brainId';
  gen bigint := (binding->>'generation')::bigint; principal text := credential->>'principalId';
  epoch bigint := (credential->>'credentialEpoch')::bigint; command_id text := command->>'commandId';
  command_digest text := command->>'digest'; current_epoch bigint; current_status text;
  grant_key text := credential->>'grantId'; grant_revision bigint := (credential->>'grantRevision')::bigint;
  grant_epoch bigint := (credential->>'grantEpoch')::bigint;
BEGIN
  IF binding - ARRAY['environmentId','callerScopeId','brainScopeId','brainId','generation'] <> '{}'::jsonb
      OR credential - ARRAY['principalId','actorId','credentialEpoch','grantId','grantRevision','grantEpoch',
        'cogneeUserId','credentialRef','effectiveAt'] <> '{}'::jsonb
      OR command - ARRAY['eventId','commandId','digest','correlationId'] <> '{}'::jsonb
      OR v2.brain_registry_safe_json(binding) IS NOT TRUE OR v2.brain_registry_safe_json(credential) IS NOT TRUE
      OR v2.brain_registry_safe_json(command) IS NOT TRUE
      OR v2.brain_registry_writer_authorized(env, caller, brain_scope, brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain), 0));
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain,principal), 0));
  IF v2.brain_registry_replayed(command_id, command_digest, 'credential_provisioned',
      env, caller, brain_scope, brain, gen, epoch) THEN
    IF NOT EXISTS (SELECT 1 FROM v2.brain_principal_credentials held WHERE
        (held.environment_id,held.caller_scope_id,held.brain_scope_id,held.brain_id,held.generation,
          held.principal_id,held.credential_epoch,held.actor_id,held.grant_id,held.grant_revision,held.grant_epoch,
          held.cognee_user_id,held.credential_ref,held.effective_at) =
        (env,caller,brain_scope,brain,gen,principal,epoch,credential->>'actorId',grant_key,grant_revision,grant_epoch,
          (credential->>'cogneeUserId')::uuid,credential->>'credentialRef',(credential->>'effectiveAt')::timestamptz)) THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE = '23505';
    END IF;
    RETURN epoch;
  END IF;
  SELECT credential_epoch,status INTO current_epoch,current_status FROM v2.brain_principal_credentials
    WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id) =
      (env,caller,brain_scope,brain,gen,principal)
    ORDER BY credential_epoch DESC LIMIT 1;
  IF COALESCE(current_epoch, -1) IS DISTINCT FROM expected_epoch
      OR epoch IS DISTINCT FROM expected_epoch + 1
      OR (current_epoch IS NOT NULL AND current_status <> 'revoked')
      OR EXISTS (SELECT 1 FROM v2.brain_principal_credentials pending WHERE
        (pending.environment_id,pending.caller_scope_id,pending.brain_scope_id,pending.brain_id,
          pending.principal_id,pending.status) = (env,caller,brain_scope,brain,principal,'revocation_pending'))
      OR v2.brain_registry_target_cohort_authorized(env,caller,brain_scope,brain,gen,principal,
        credential->>'actorId',grant_key,grant_revision,grant_epoch,clock_timestamp()) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_credential_epoch_conflict' USING ERRCODE = '40001';
  END IF;
  INSERT INTO v2.brain_principal_credentials
    (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance,
      principal_id,actor_id,credential_epoch,grant_id,grant_revision,grant_epoch,cognee_user_id,credential_ref,status,effective_at,
      provision_command_id,provision_command_digest)
  SELECT env,caller,brain_scope,brain,gen,provider_instance,principal,credential->>'actorId',epoch,
    grant_key,grant_revision,grant_epoch,
    (credential->>'cogneeUserId')::uuid,credential->>'credentialRef','active',
    (credential->>'effectiveAt')::timestamptz,command_id,command_digest
  FROM v2.brain_route_generations WHERE
    (environment_id,caller_scope_id,brain_scope_id,brain_id,generation) = (env,caller,brain_scope,brain,gen);
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,credential_epoch,principal_id,actor_id,reason,correlation_id,grant_id,grant_revision,grant_epoch)
  VALUES ((command->>'eventId')::uuid,command_id,command_digest,'credential_provisioned',env,caller,brain_scope,brain,
    gen,epoch,principal,credential->>'actorId','credential_epoch',command->>'correlationId',grant_key,grant_revision,grant_epoch);
  RETURN epoch;
END
$$;
ALTER FUNCTION v2.advance_brain_credential_epoch(jsonb,bigint,jsonb,jsonb) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.advance_brain_credential_epoch(jsonb,bigint,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.advance_brain_credential_epoch(jsonb,bigint,jsonb,jsonb) TO v2_registry_credential_writer;

CREATE FUNCTION v2.revoke_brain_principal_credential(binding jsonb, expected_epoch bigint, command jsonb)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE env text := binding->>'environmentId'; caller text := binding->>'callerScopeId';
  brain_scope text := binding->>'brainScopeId'; brain text := binding->>'brainId';
  gen bigint := (binding->>'generation')::bigint; principal text := binding->>'principalId';
  next_epoch bigint := expected_epoch + 1; command_id text := command->>'commandId';
  command_digest text := command->>'digest'; held v2.brain_principal_credentials%ROWTYPE;
BEGIN
  IF binding - ARRAY['environmentId','callerScopeId','brainScopeId','brainId','generation','principalId'] <> '{}'::jsonb
      OR command - ARRAY['eventId','commandId','digest','correlationId','reason'] <> '{}'::jsonb
      OR v2.brain_registry_safe_json(binding) IS NOT TRUE OR v2.brain_registry_safe_json(command) IS NOT TRUE
      OR v2.brain_registry_writer_authorized(env, caller, brain_scope, brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain), 0));
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain,principal), 0));
  IF v2.brain_registry_replayed(command_id, command_digest, 'credential_revoke_requested',
      env, caller, brain_scope, brain, gen, next_epoch) THEN
    IF NOT EXISTS (SELECT 1 FROM v2.brain_principal_credentials marker WHERE
        (marker.environment_id,marker.caller_scope_id,marker.brain_scope_id,marker.brain_id,marker.generation,
          marker.principal_id,marker.credential_epoch,marker.status,marker.provision_command_id,marker.provision_command_digest) =
        (env,caller,brain_scope,brain,gen,principal,next_epoch,'revoked',command_id,command_digest)) THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE = '23505';
    END IF;
    RETURN next_epoch;
  END IF;
  SELECT * INTO held FROM v2.brain_principal_credentials WHERE
    (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,credential_epoch,status) =
    (env,caller,brain_scope,brain,gen,principal,expected_epoch,'active') FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'brain_credential_revoke_conflict' USING ERRCODE = '40001'; END IF;
  UPDATE v2.brain_principal_credentials SET status='revocation_pending',revoked_at=clock_timestamp()
  WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,credential_epoch) =
    (env,caller,brain_scope,brain,gen,principal,expected_epoch);
  INSERT INTO v2.brain_principal_credentials
    (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,provider_instance,
      principal_id,actor_id,credential_epoch,grant_id,grant_revision,grant_epoch,status,effective_at,revoked_at,
      provision_command_id,provision_command_digest)
  VALUES (env,caller,brain_scope,brain,gen,held.provider_instance,principal,held.actor_id,next_epoch,
    held.grant_id,held.grant_revision,held.grant_epoch,'revoked',
    clock_timestamp(),clock_timestamp(),command_id,command_digest);
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,credential_epoch,principal_id,actor_id,reason,correlation_id,grant_id,grant_revision,grant_epoch)
  VALUES ((command->>'eventId')::uuid,command_id,command_digest,'credential_revoke_requested',
    env,caller,brain_scope,brain,gen,next_epoch,principal,held.actor_id,command->>'reason',command->>'correlationId',
    held.grant_id,held.grant_revision,held.grant_epoch);
  RETURN next_epoch;
END
$$;
ALTER FUNCTION v2.revoke_brain_principal_credential(jsonb,bigint,jsonb) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.revoke_brain_principal_credential(jsonb,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.revoke_brain_principal_credential(jsonb,bigint,jsonb) TO v2_registry_credential_writer;

CREATE FUNCTION v2.ack_brain_principal_credential_revocation(binding jsonb, pending_epoch bigint, command jsonb)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE env text := binding->>'environmentId'; caller text := binding->>'callerScopeId';
  brain_scope text := binding->>'brainScopeId'; brain text := binding->>'brainId';
  gen bigint := (binding->>'generation')::bigint; principal text := binding->>'principalId';
  command_id text := command->>'commandId'; command_digest text := command->>'digest';
  held v2.brain_principal_credentials%ROWTYPE;
BEGIN
  IF binding - ARRAY['environmentId','callerScopeId','brainScopeId','brainId','generation','principalId'] <> '{}'::jsonb
      OR command - ARRAY['eventId','commandId','digest','correlationId'] <> '{}'::jsonb
      OR v2.brain_registry_safe_json(binding) IS NOT TRUE OR v2.brain_registry_safe_json(command) IS NOT TRUE
      OR v2.brain_registry_writer_authorized(env,caller,brain_scope,brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain), 0));
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain,principal), 0));
  IF v2.brain_registry_replayed(command_id,command_digest,'reconciled',env,caller,brain_scope,brain,gen,pending_epoch) THEN
    RETURN pending_epoch;
  END IF;
  SELECT * INTO held FROM v2.brain_principal_credentials pending WHERE
    (pending.environment_id,pending.caller_scope_id,pending.brain_scope_id,pending.brain_id,pending.generation,
      pending.principal_id,pending.credential_epoch,pending.status) =
    (env,caller,brain_scope,brain,gen,principal,pending_epoch,'revocation_pending') FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'brain_credential_ack_conflict' USING ERRCODE = '40001';
  END IF;
  UPDATE v2.brain_principal_credentials
  SET status='revoked',cognee_user_id=NULL,credential_ref=NULL
  WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,credential_epoch) =
    (env,caller,brain_scope,brain,gen,principal,pending_epoch);
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,credential_epoch,principal_id,actor_id,reason,correlation_id,grant_id,grant_revision,grant_epoch)
  VALUES ((command->>'eventId')::uuid,command_id,command_digest,'reconciled',env,caller,brain_scope,brain,gen,
    pending_epoch,principal,held.actor_id,'credential_revocation_ack',command->>'correlationId',
    held.grant_id,held.grant_revision,held.grant_epoch);
  RETURN pending_epoch;
END
$$;
ALTER FUNCTION v2.ack_brain_principal_credential_revocation(jsonb,bigint,jsonb) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.ack_brain_principal_credential_revocation(jsonb,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.ack_brain_principal_credential_revocation(jsonb,bigint,jsonb)
  TO v2_registry_credential_writer;

CREATE FUNCTION v2.brain_ticket_binding_live(env text, caller text, brain_scope text, brain text, gen bigint,
  principal text, actor_key text, epoch bigint, grant_key text, grant_rev bigint, grant_epoch_key bigint)
RETURNS boolean LANGUAGE sql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.brain_principal_credentials credential WHERE
      (credential.environment_id,credential.caller_scope_id,credential.brain_scope_id,credential.brain_id,
        credential.generation,credential.principal_id,credential.actor_id,credential.credential_epoch,credential.status,
        credential.grant_id,credential.grant_revision,credential.grant_epoch) =
      (env,caller,brain_scope,brain,gen,principal,actor_key,epoch,'active',grant_key,
        grant_rev,grant_epoch_key)
      AND credential.effective_at <= clock_timestamp()
      AND v2.brain_registry_target_cohort_authorized(env,caller,brain_scope,brain,gen,principal,actor_key,
        grant_key,grant_rev,grant_epoch_key,clock_timestamp()))
$$;
REVOKE ALL ON FUNCTION v2.brain_ticket_binding_live(text,text,text,text,bigint,text,text,bigint,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_ticket_binding_live(text,text,text,text,bigint,text,text,bigint,text,bigint,bigint)
  TO v2_credential_provisioner;

CREATE FUNCTION v2.issue_brain_ticket(ticket jsonb, command jsonb)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE env text := ticket->>'environmentId'; caller text := ticket->>'callerScopeId';
  brain_scope text := ticket->>'brainScopeId'; brain text := ticket->>'brainId';
  gen bigint := (ticket->>'generation')::bigint; principal text := ticket->>'principalId';
  epoch bigint := (ticket->>'credentialEpoch')::bigint; command_id text := command->>'commandId';
  command_digest text := command->>'digest'; ticket_key text := ticket->>'ticketDigest';
BEGIN
  IF ticket - ARRAY['environmentId','callerScopeId','brainScopeId','brainId','generation','credentialEpoch',
      'principalId','actorId','grantId','grantRevision','grantEpoch','policyDecisionId','turnGoalId','turnWorkflowId',
      'turnRunId','turnActivityId','turnAttempt','turnParticipantId','ticketDigest','issuerWorkloadId','expiresAt'] <> '{}'::jsonb
      OR command - ARRAY['eventId','commandId','digest','correlationId'] <> '{}'::jsonb
      OR v2.brain_registry_safe_json(ticket) IS NOT TRUE OR v2.brain_registry_safe_json(command) IS NOT TRUE
      OR v2.brain_registry_writer_authorized(env,caller,brain_scope,brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain), 0));
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain,principal), 0));
  IF v2.brain_registry_replayed(command_id,command_digest,'ticket_issued',env,caller,brain_scope,brain,gen,epoch) THEN
    IF NOT EXISTS (SELECT 1 FROM v2.brain_provider_events issued WHERE
      issued.event_type='ticket_issued' AND issued.idempotency_key=command_id AND
      (issued.environment_id,issued.caller_scope_id,issued.ticket_digest,issued.principal_id,issued.actor_id,
        issued.grant_id,issued.grant_revision,issued.grant_epoch,issued.policy_decision_id,issued.turn_goal_id,
        issued.turn_workflow_id,issued.turn_run_id,issued.turn_activity_id,issued.turn_attempt,issued.turn_participant_id,
        issued.issuer_workload_id,issued.ticket_expires_at) =
      (env,caller,ticket_key,principal,ticket->>'actorId',ticket->>'grantId',(ticket->>'grantRevision')::bigint,
        (ticket->>'grantEpoch')::bigint,ticket->>'policyDecisionId',ticket->>'turnGoalId',ticket->>'turnWorkflowId',
        ticket->>'turnRunId',ticket->>'turnActivityId',(ticket->>'turnAttempt')::integer,ticket->>'turnParticipantId',
        ticket->>'issuerWorkloadId',(ticket->>'expiresAt')::timestamptz)) THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE = '23505';
    END IF;
    RETURN ticket_key;
  END IF;
  IF v2.brain_ticket_binding_live(env,caller,brain_scope,brain,gen,principal,ticket->>'actorId',epoch,
      ticket->>'grantId',(ticket->>'grantRevision')::bigint,(ticket->>'grantEpoch')::bigint) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_ticket_binding_unavailable' USING ERRCODE = '42501';
  END IF;
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,credential_epoch,principal_id,actor_id,reason,correlation_id,grant_id,grant_revision,grant_epoch,
      policy_decision_id,turn_goal_id,turn_workflow_id,turn_run_id,turn_activity_id,turn_attempt,turn_participant_id,
      ticket_digest,issuer_workload_id,ticket_expires_at)
  VALUES ((command->>'eventId')::uuid,command_id,command_digest,'ticket_issued',env,caller,brain_scope,brain,gen,epoch,
    principal,ticket->>'actorId','ticket_issue',command->>'correlationId',ticket->>'grantId',
    (ticket->>'grantRevision')::bigint,(ticket->>'grantEpoch')::bigint,ticket->>'policyDecisionId',ticket->>'turnGoalId',
    ticket->>'turnWorkflowId',ticket->>'turnRunId',ticket->>'turnActivityId',(ticket->>'turnAttempt')::integer,
    ticket->>'turnParticipantId',ticket_key,ticket->>'issuerWorkloadId',(ticket->>'expiresAt')::timestamptz);
  RETURN ticket_key;
END
$$;
ALTER FUNCTION v2.issue_brain_ticket(jsonb,jsonb) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.issue_brain_ticket(jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.issue_brain_ticket(jsonb,jsonb) TO v2_registry_credential_writer;

CREATE FUNCTION v2.consume_brain_ticket(ticket jsonb, command jsonb)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE env text := ticket->>'environmentId'; caller text := ticket->>'callerScopeId';
  brain_scope text := ticket->>'brainScopeId'; brain text := ticket->>'brainId';
  gen bigint := (ticket->>'generation')::bigint; principal text := ticket->>'principalId';
  epoch bigint := (ticket->>'credentialEpoch')::bigint; command_id text := command->>'commandId';
  command_digest text := command->>'digest'; ticket_key text := ticket->>'ticketDigest';
  issued v2.brain_provider_events%ROWTYPE;
  is_replay boolean;
  consumed_time timestamptz;
BEGIN
  IF ticket - ARRAY['environmentId','callerScopeId','brainScopeId','brainId','generation','credentialEpoch',
      'principalId','actorId','grantId','grantRevision','grantEpoch','policyDecisionId','turnGoalId','turnWorkflowId',
      'turnRunId','turnActivityId','turnAttempt','turnParticipantId','ticketDigest','issuerWorkloadId','expiresAt'] <> '{}'::jsonb
      OR command - ARRAY['eventId','commandId','digest','correlationId'] <> '{}'::jsonb
      OR v2.brain_registry_safe_json(ticket) IS NOT TRUE OR v2.brain_registry_safe_json(command) IS NOT TRUE
      OR v2.brain_registry_writer_authorized(env,caller,brain_scope,brain) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_registry_scope_unavailable' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain), 0));
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',env,caller,brain_scope,brain,principal), 0));
  is_replay := v2.brain_registry_replayed(command_id,command_digest,'ticket_consumed',env,caller,brain_scope,brain,gen,epoch);
  -- An immutable issue event supplies the invocation key before the worker writes its outcome.
  SELECT * INTO issued FROM v2.brain_provider_events candidate
    WHERE candidate.event_type='ticket_issued' AND candidate.ticket_digest=ticket_key;
  IF NOT FOUND OR (issued.environment_id,issued.caller_scope_id,issued.brain_scope_id,issued.brain_id,issued.generation,
      issued.credential_epoch,issued.principal_id,issued.actor_id,issued.grant_id,issued.grant_revision,issued.grant_epoch,
      issued.policy_decision_id,issued.turn_goal_id,issued.turn_workflow_id,issued.turn_run_id,issued.turn_activity_id,
      issued.turn_attempt,issued.turn_participant_id,issued.issuer_workload_id,issued.ticket_expires_at) IS DISTINCT FROM
    (env,caller,brain_scope,brain,gen,epoch,principal,ticket->>'actorId',ticket->>'grantId',
      (ticket->>'grantRevision')::bigint,(ticket->>'grantEpoch')::bigint,ticket->>'policyDecisionId',ticket->>'turnGoalId',
      ticket->>'turnWorkflowId',ticket->>'turnRunId',ticket->>'turnActivityId',(ticket->>'turnAttempt')::integer,
      ticket->>'turnParticipantId',ticket->>'issuerWorkloadId',(ticket->>'expiresAt')::timestamptz) THEN
    IF is_replay THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE = '23505';
    END IF;
    RAISE EXCEPTION 'brain_ticket_consume_conflict' USING ERRCODE = '40001';
  END IF;
  IF is_replay THEN
    IF NOT EXISTS (SELECT 1 FROM v2.brain_provider_events receipt
      WHERE (receipt.environment_id,receipt.caller_scope_id,receipt.idempotency_key,receipt.ticket_digest) =
        (env,caller,command_id,ticket_key)) THEN
      RAISE EXCEPTION 'brain_registry_command_conflict' USING ERRCODE = '23505';
    END IF;
    RETURN NULL; -- Acknowledges the committed consume without authorizing another login.
  END IF;
  IF EXISTS (SELECT 1 FROM v2.brain_provider_events consumed
        WHERE consumed.event_type='ticket_consumed' AND consumed.ticket_digest=ticket_key)
      OR v2.brain_ticket_turn_recorded(caller,issued.turn_goal_id,issued.turn_workflow_id,issued.turn_run_id,
        issued.turn_activity_id,issued.turn_attempt,issued.turn_participant_id) THEN
    RAISE EXCEPTION 'brain_ticket_consume_conflict' USING ERRCODE = '40001';
  END IF;
  IF v2.brain_ticket_binding_live(env,caller,brain_scope,brain,gen,principal,issued.actor_id,epoch,
      issued.grant_id,issued.grant_revision,issued.grant_epoch) IS NOT TRUE THEN
    RAISE EXCEPTION 'brain_ticket_binding_unavailable' USING ERRCODE = '42501';
  END IF;
  consumed_time := clock_timestamp();
  IF issued.ticket_expires_at <= consumed_time THEN
    RAISE EXCEPTION 'brain_ticket_consume_conflict' USING ERRCODE = '40001';
  END IF;
  INSERT INTO v2.brain_provider_events
    (event_id,idempotency_key,command_digest,event_type,environment_id,caller_scope_id,brain_scope_id,brain_id,
      generation,credential_epoch,principal_id,actor_id,reason,correlation_id,grant_id,grant_revision,grant_epoch,
      policy_decision_id,turn_goal_id,turn_workflow_id,turn_run_id,turn_activity_id,turn_attempt,turn_participant_id,
      ticket_digest,issuer_workload_id,ticket_expires_at,ticket_consumed_at)
  VALUES ((command->>'eventId')::uuid,command_id,command_digest,'ticket_consumed',env,caller,brain_scope,brain,gen,epoch,
    principal,ticket->>'actorId','ticket_consume',command->>'correlationId',ticket->>'grantId',
    (ticket->>'grantRevision')::bigint,(ticket->>'grantEpoch')::bigint,ticket->>'policyDecisionId',ticket->>'turnGoalId',
    ticket->>'turnWorkflowId',ticket->>'turnRunId',ticket->>'turnActivityId',(ticket->>'turnAttempt')::integer,
    ticket->>'turnParticipantId',ticket_key,ticket->>'issuerWorkloadId',(ticket->>'expiresAt')::timestamptz,
    consumed_time);
  RETURN ticket_key;
END
$$;
ALTER FUNCTION v2.consume_brain_ticket(jsonb,jsonb) OWNER TO v2_credential_provisioner;
REVOKE ALL ON FUNCTION v2.consume_brain_ticket(jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.consume_brain_ticket(jsonb,jsonb) TO v2_registry_credential_writer;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy, v2_registry_controller, v2_credential_provisioner;
