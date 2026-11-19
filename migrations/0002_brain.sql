CREATE TABLE v2.brains (
  scope_id text NOT NULL REFERENCES v2.scopes,
  brain_id v2.id NOT NULL,
  owner_id v2.id NOT NULL,
  key_id v2.id NOT NULL UNIQUE,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, brain_id),
  FOREIGN KEY (scope_id, owner_id) REFERENCES v2.memberships,
  CHECK (v2.json_scope(body->'scope') IS NOT DISTINCT FROM scope_id
    AND (body->>'brainId') IS NOT DISTINCT FROM brain_id
    AND (body->>'ownerPrincipalId') IS NOT DISTINCT FROM owner_id
    AND (body->>'keyId') IS NOT DISTINCT FROM key_id
    AND (body->>'kind') IS NOT DISTINCT FROM CASE
      WHEN split_part(scope_id, '|', 1) = 'personal_domain' THEN 'personal'
      WHEN split_part(scope_id, '|', 4) <> '' THEN 'product'
      WHEN split_part(scope_id, '|', 3) = '' THEN 'company' END
    AND (split_part(scope_id, '|', 3) = '' OR split_part(scope_id, '|', 4) <> ''))
);

CREATE TABLE v2.sources (
  scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  source_id v2.id NOT NULL,
  source_revision v2.id NOT NULL,
  acl_revision v2.counter NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id, brain_id, source_id),
  UNIQUE (scope_id, brain_id, source_id, source_revision),
  FOREIGN KEY (scope_id, brain_id) REFERENCES v2.brains,
  CHECK (v2.json_scope(body->'scope') IS NOT DISTINCT FROM scope_id
    AND (body->>'brainId') IS NOT DISTINCT FROM brain_id
    AND (body->>'sourceId') IS NOT DISTINCT FROM source_id
    AND (body->>'sourceRevision') IS NOT DISTINCT FROM source_revision
    AND ((body->>'aclRevision')::bigint) IS NOT DISTINCT FROM acl_revision)
);

CREATE TABLE v2.documents (
  scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  document_id v2.id NOT NULL,
  source_id v2.id NOT NULL,
  source_revision v2.id NOT NULL,
  source_acl_revision v2.counter NOT NULL,
  acl_revision v2.counter NOT NULL,
  expires_at timestamptz NOT NULL,
  body jsonb NOT NULL,
  document_revision v2.counter NOT NULL,
  document_digest v2.digest GENERATED ALWAYS AS (body->>'digest') STORED NOT NULL,
  PRIMARY KEY (scope_id, brain_id, document_id),
  FOREIGN KEY (scope_id, brain_id, source_id, source_revision)
    REFERENCES v2.sources(scope_id, brain_id, source_id, source_revision),
  CHECK (v2.json_scope(body->'scope') IS NOT DISTINCT FROM scope_id
    AND (body->>'brainId') IS NOT DISTINCT FROM brain_id
    AND (body->>'documentId') IS NOT DISTINCT FROM document_id
    AND (body#>>'{source,sourceId}') IS NOT DISTINCT FROM source_id
    AND (body#>>'{source,sourceRevision}') IS NOT DISTINCT FROM source_revision
    AND ((body#>>'{source,aclRevision}')::bigint) IS NOT DISTINCT FROM source_acl_revision)
);

CREATE TABLE v2.source_acl (
  scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  source_id v2.id NOT NULL,
  grantee_scope text NOT NULL,
  principal_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  acl_revision v2.counter NOT NULL,
  export_allowed boolean NOT NULL DEFAULT false,
  PRIMARY KEY (scope_id, brain_id, source_id, grantee_scope, principal_id, acl_revision),
  FOREIGN KEY (scope_id, brain_id, source_id) REFERENCES v2.sources,
  FOREIGN KEY (grantee_scope, principal_id, actor_id) REFERENCES v2.memberships(scope_id, principal_id, actor_id)
);

CREATE TABLE v2.document_acl (
  scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  document_id v2.id NOT NULL,
  grantee_scope text NOT NULL,
  principal_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  acl_revision v2.counter NOT NULL,
  export_allowed boolean NOT NULL DEFAULT false,
  PRIMARY KEY (scope_id, brain_id, document_id, grantee_scope, principal_id, acl_revision),
  FOREIGN KEY (scope_id, brain_id, document_id) REFERENCES v2.documents,
  FOREIGN KEY (grantee_scope, principal_id, actor_id) REFERENCES v2.memberships(scope_id, principal_id, actor_id)
);

CREATE TABLE v2.memory_identities (
  scope_id text NOT NULL,
  memory_id v2.id NOT NULL,
  brain_id v2.id NOT NULL,
  PRIMARY KEY (scope_id, memory_id),
  UNIQUE (scope_id, memory_id, brain_id),
  FOREIGN KEY (scope_id, brain_id) REFERENCES v2.brains
);
ALTER TABLE v2.memory_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.memory_identities FORCE ROW LEVEL SECURITY;
CREATE POLICY provision ON v2.memory_identities TO v2_provision USING (true) WITH CHECK (true);
CREATE POLICY lookup ON v2.memory_identities FOR SELECT TO v2_policy USING (true);
GRANT SELECT, INSERT ON v2.memory_identities TO v2_provision;
GRANT SELECT ON v2.memory_identities TO v2_policy;

CREATE TABLE v2.grant_epochs (
  scope_id text NOT NULL REFERENCES v2.scopes,
  grant_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  revoke_epoch v2.counter NOT NULL,
  policy_version v2.id NOT NULL,
  PRIMARY KEY (scope_id, grant_id)
);

CREATE TABLE v2.grants (
  scope_id text NOT NULL,
  grant_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  revoke_epoch v2.counter NOT NULL,
  policy_version v2.id NOT NULL,
  grantor_scope text NOT NULL,
  grantor_actor v2.id NOT NULL,
  grantor_principal v2.id NOT NULL,
  grantee_scope text NOT NULL,
  grantee_actor v2.id NOT NULL,
  grantee_principal v2.id NOT NULL,
  parent_id v2.id,
  parent_revision v2.counter,
  parent_epoch v2.counter,
  capability_id v2.id NOT NULL,
  resource_kind v2.id NOT NULL,
  resource_id v2.id NOT NULL,
  action v2.id NOT NULL,
  purpose v2.id NOT NULL,
  export_allowed boolean NOT NULL,
  delegation_allowed boolean NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL CHECK (expires_at > issued_at),
  body jsonb NOT NULL,
  approval_goal_id v2.id GENERATED ALWAYS AS (body#>>'{capability,resource,goalId}') STORED,
  approval_plan_id v2.id GENERATED ALWAYS AS (body#>>'{capability,resource,planId}') STORED,
  approval_task_id v2.id GENERATED ALWAYS AS (body#>>'{capability,resource,taskId}') STORED,
  PRIMARY KEY (scope_id, grant_id, revision, revoke_epoch),
  FOREIGN KEY (scope_id, grant_id) REFERENCES v2.grant_epochs,
  FOREIGN KEY (scope_id, parent_id, parent_revision, parent_epoch) REFERENCES v2.grants DEFERRABLE,
  FOREIGN KEY (grantee_scope, grantee_principal, grantee_actor) REFERENCES v2.memberships(scope_id, principal_id, actor_id),
  FOREIGN KEY (grantor_scope, grantor_principal, grantor_actor) REFERENCES v2.memberships(scope_id, principal_id, actor_id),
  CHECK ((parent_id IS NULL AND parent_revision IS NULL AND parent_epoch IS NULL AND grantor_scope = scope_id)
    OR (parent_id IS NOT NULL AND parent_revision IS NOT NULL AND parent_epoch IS NOT NULL AND parent_id <> grant_id)),
  CHECK (CASE WHEN resource_kind = 'approval' THEN
    approval_goal_id IS NOT NULL AND approval_plan_id IS NOT NULL
    AND (body#>'{capability,resource}') ? 'taskId'
    AND (body#>>'{capability,resource,kind}') IS NOT DISTINCT FROM resource_kind
    AND (body#>>'{capability,resource,resourceId}') IS NOT DISTINCT FROM resource_id
    AND v2.json_scope(body#>'{capability,resource,scope}') IS NOT DISTINCT FROM scope_id
    AND resource_id = COALESCE(approval_task_id, approval_plan_id)
    ELSE approval_goal_id IS NULL AND approval_plan_id IS NULL AND approval_task_id IS NULL END)
);

CREATE INDEX grants_subject ON v2.grants (grantee_scope, grantee_principal, purpose, action, scope_id, resource_kind, resource_id);

CREATE FUNCTION v2.live_grant(
  resource_scope text, grant_key text, grant_revision bigint, grant_epoch bigint,
  actor text, principal text, selected text, resource_type text, resource_key text,
  requested_action text, purpose text, capability text DEFAULT NULL, policy text DEFAULT NULL,
  approval_goal text DEFAULT NULL, approval_plan text DEFAULT NULL, approval_task text DEFAULT NULL
) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  WITH RECURSIVE active AS NOT MATERIALIZED (
    SELECT g.* FROM v2.grants g JOIN v2.grant_epochs e USING (scope_id, grant_id, revision, revoke_epoch, policy_version)
    JOIN v2.memberships m ON (m.scope_id, m.principal_id, m.actor_id) =
      (g.grantor_scope, g.grantor_principal, g.grantor_actor) AND m.active
    WHERE g.scope_id = resource_scope AND g.issued_at <= statement_timestamp() AND g.expires_at > statement_timestamp()
      AND NOT EXISTS (SELECT 1 FROM v2.denials d
        WHERE (d.scope_id, d.kind, d.target_id) = (g.scope_id, 'revoke_grant', g.grant_id))
  ), chain AS (
    SELECT g.*, ARRAY[g.grant_id::text] AS visited FROM active g
    WHERE (g.grantee_actor, g.grantee_principal, g.grantee_scope) = (actor, principal, selected)
      AND (g.resource_kind, g.resource_id, g.action, g.purpose) = (resource_type, resource_key, requested_action, $11)
      AND (grant_key IS NULL OR (g.grant_id, g.revision, g.revoke_epoch) = (grant_key, grant_revision, grant_epoch))
      AND (capability IS NULL OR g.capability_id = capability) AND (policy IS NULL OR g.policy_version = policy)
      AND (resource_type <> 'approval' OR (g.approval_goal_id = approval_goal AND g.approval_plan_id = approval_plan
        AND g.approval_task_id IS NOT DISTINCT FROM approval_task))
      AND (requested_action <> 'export' OR g.export_allowed)
    UNION ALL
    SELECT p.*, c.visited || p.grant_id::text FROM chain c JOIN active p
      ON (p.grant_id, p.revision, p.revoke_epoch, p.policy_version) =
         (c.parent_id, c.parent_revision, c.parent_epoch, c.policy_version)
      AND (p.grantee_scope, p.grantee_actor, p.grantee_principal) =
          (c.grantor_scope, c.grantor_actor, c.grantor_principal)
      AND (p.grantee_scope, p.capability_id, p.resource_kind, p.resource_id, p.action, p.purpose) =
          (c.grantee_scope, c.capability_id, c.resource_kind, c.resource_id, c.action, c.purpose)
      AND (p.approval_goal_id,p.approval_plan_id,p.approval_task_id) IS NOT DISTINCT FROM
          (c.approval_goal_id,c.approval_plan_id,c.approval_task_id)
      AND p.delegation_allowed AND (NOT c.export_allowed OR p.export_allowed)
      AND c.issued_at >= p.issued_at AND c.expires_at <= p.expires_at
      AND NOT p.grant_id::text = ANY(c.visited)
  )
  SELECT EXISTS (SELECT 1 FROM chain c WHERE c.parent_id IS NULL
    AND (split_part(c.scope_id, '|', 1) <> 'personal_domain' OR EXISTS (
      SELECT 1 FROM v2.brains b WHERE b.scope_id = c.scope_id AND b.owner_id = c.grantor_principal
        AND b.brain_id = CASE c.resource_kind
          WHEN 'brain' THEN c.resource_id
          WHEN 'source' THEN (SELECT s.brain_id FROM v2.sources s
            WHERE (s.scope_id,s.source_id) = (c.scope_id,c.resource_id))
          WHEN 'document' THEN (SELECT d.brain_id FROM v2.documents d
            WHERE (d.scope_id,d.document_id) = (c.scope_id,c.resource_id))
          WHEN 'memory' THEN (SELECT m.brain_id FROM v2.memory_identities m
            WHERE (m.scope_id,m.memory_id) = (c.scope_id,c.resource_id))
        END)))
$$;
ALTER FUNCTION v2.live_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text,text) OWNER TO v2_policy;
-- The generic helper is private to policy functions, never a grant probe for the app role.
REVOKE ALL ON FUNCTION v2.live_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text,text) FROM PUBLIC;

CREATE FUNCTION v2.selected_grant(row_scope text, resource_type text, resource_key text) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT v2.live_grant(row_scope, NULL, NULL, NULL, v2.setting('actor'), v2.setting('principal'),
     v2.selected_scope(), resource_type, resource_key, v2.setting('action'), v2.setting('purpose'))
$$;

CREATE FUNCTION v2.can_brain(row_scope text, target_brain text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT v2.setting('action') IN ('read','export') AND v2.binding(v2.setting('action'))
    AND EXISTS (SELECT 1 FROM v2.brains b WHERE b.scope_id = row_scope AND b.brain_id = target_brain AND (
      (b.scope_id = v2.selected_scope() AND (b.body->>'kind' <> 'personal' OR b.owner_id = v2.setting('principal')))
      OR v2.selected_grant(row_scope, 'brain', target_brain)
    ))
$$;
ALTER FUNCTION v2.can_brain(text,text) OWNER TO v2_policy;

CREATE FUNCTION v2.source_acl_allows(row_scope text, target_brain text, target_source text, acl bigint) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM v2.source_acl a
    WHERE (a.scope_id, a.brain_id, a.source_id, a.acl_revision) = (row_scope, target_brain, target_source, acl)
      AND (a.grantee_scope, a.actor_id, a.principal_id) = (v2.selected_scope(), v2.setting('actor'), v2.setting('principal'))
      AND (v2.setting('action') <> 'export' OR a.export_allowed))
$$;

CREATE FUNCTION v2.can_source(row_scope text, target_brain text, target_source text, acl bigint) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT v2.setting('action') IN ('read','export') AND v2.binding(v2.setting('action'))
    AND v2.source_acl_allows(row_scope, target_brain, target_source, acl)
    AND (v2.can_brain(row_scope, target_brain) OR v2.selected_grant(row_scope, 'source', target_source))
$$;
ALTER FUNCTION v2.can_source(text,text,text,bigint) OWNER TO v2_policy;

CREATE FUNCTION v2.can_document(row_scope text, target_brain text, target_doc text,
  pinned_revision bigint, pinned_digest text, target_memory text DEFAULT NULL)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT v2.setting('action') IN ('read','export') AND v2.binding(v2.setting('action'))
    AND EXISTS (SELECT 1 FROM v2.documents d JOIN v2.sources s USING (scope_id, brain_id, source_id, source_revision)
      JOIN v2.document_acl a USING (scope_id, brain_id, document_id)
      WHERE (d.scope_id, d.brain_id, d.document_id) = (row_scope, target_brain, target_doc)
        AND (d.document_revision, d.document_digest) = (pinned_revision, pinned_digest)
        AND (a.grantee_scope, a.actor_id, a.principal_id, a.acl_revision) =
          (v2.selected_scope(), v2.setting('actor'), v2.setting('principal'), d.acl_revision)
        AND d.source_acl_revision = s.acl_revision AND d.expires_at > statement_timestamp()
        AND (v2.setting('action') <> 'export' OR a.export_allowed)
        AND v2.source_acl_allows(row_scope, target_brain, d.source_id, s.acl_revision)
        AND (v2.can_brain(row_scope, target_brain) OR v2.selected_grant(row_scope, 'source', d.source_id)
          OR v2.selected_grant(row_scope, 'document', target_doc)
          OR v2.selected_grant(row_scope, 'memory', target_memory))
        AND NOT EXISTS (SELECT 1 FROM v2.denials t WHERE (t.scope_id, t.kind, t.brain_id, t.target_id) =
          (d.scope_id, 'tombstone_document', d.brain_id, d.document_id)))
$$;
ALTER FUNCTION v2.can_document(text,text,text,bigint,text,text) OWNER TO v2_policy;

CREATE TABLE v2.memory_versions (
  scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  memory_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  document_id v2.id NOT NULL,
  expires_at timestamptz NOT NULL,
  tombstoned boolean NOT NULL,
  body jsonb NOT NULL,
  document_revision v2.counter NOT NULL,
  document_digest v2.digest GENERATED ALWAYS AS (body#>>'{document,digest}') STORED NOT NULL,
  PRIMARY KEY (scope_id, brain_id, memory_id, revision),
  FOREIGN KEY (scope_id, brain_id, document_id) REFERENCES v2.documents,
  CHECK (v2.json_scope(body#>'{brain,scope}') IS NOT DISTINCT FROM scope_id
    AND (body#>>'{brain,brainId}') IS NOT DISTINCT FROM brain_id
    AND v2.json_scope(body#>'{document,scope}') IS NOT DISTINCT FROM scope_id
    AND (body#>>'{document,brainId}') IS NOT DISTINCT FROM brain_id
    AND (body#>>'{document,documentId}') IS NOT DISTINCT FROM document_id
    AND (body->>'memoryId') IS NOT DISTINCT FROM memory_id
    AND ((body->>'revision')::bigint) IS NOT DISTINCT FROM revision
    AND ((body->>'expiresAt')::timestamptz) IS NOT DISTINCT FROM expires_at
    AND (body ? 'tombstone') = tombstoned
    AND jsonb_typeof(body->'lineage') IS NOT DISTINCT FROM 'array'
    AND jsonb_typeof(body->'contentRef') IS NOT DISTINCT FROM 'object')
);

CREATE TABLE v2.chunks (
  scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  document_id v2.id NOT NULL,
  document_revision v2.counter NOT NULL,
  document_digest v2.digest NOT NULL,
  ordinal v2.counter NOT NULL,
  content_digest v2.digest NOT NULL,
  lexical tsvector NOT NULL,
  embedding public.vector NOT NULL,
  PRIMARY KEY (scope_id, brain_id, document_id, document_revision, ordinal),
  FOREIGN KEY (scope_id, brain_id, document_id) REFERENCES v2.documents
);

CREATE TABLE v2.artifacts (
  scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  evidence_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  digest v2.digest NOT NULL,
  ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
  PRIMARY KEY (scope_id, brain_id, evidence_id, revision)
);

CREATE TABLE v2.artifact_documents (
  scope_id text NOT NULL,
  brain_id v2.id NOT NULL,
  evidence_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  document_scope_id text NOT NULL,
  document_brain_id v2.id NOT NULL,
  document_id v2.id NOT NULL,
  source_revision v2.id NOT NULL,
  document_digest v2.digest NOT NULL,
  document_revision v2.counter NOT NULL,
  PRIMARY KEY (scope_id, brain_id, evidence_id, revision, document_scope_id, document_brain_id, document_id),
  FOREIGN KEY (scope_id, brain_id, evidence_id, revision) REFERENCES v2.artifacts,
  FOREIGN KEY (document_scope_id, document_brain_id, document_id) REFERENCES v2.documents
);

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['brains','sources','documents','source_acl','document_acl',
    'grant_epochs','grants','memory_versions','chunks','artifacts','artifact_documents'] LOOP
    EXECUTE format('ALTER TABLE v2.%I ENABLE ROW LEVEL SECURITY', relation);
    EXECUTE format('ALTER TABLE v2.%I FORCE ROW LEVEL SECURITY', relation);
    EXECUTE format('CREATE POLICY lookup ON v2.%I FOR SELECT TO v2_policy USING (true)', relation);
    EXECUTE format('CREATE POLICY provision ON v2.%I TO v2_provision USING (true) WITH CHECK (true)', relation);
    EXECUTE format('GRANT SELECT ON v2.%I TO v2_policy', relation);
    EXECUTE format('GRANT SELECT, INSERT ON v2.%I TO v2_provision', relation);
  END LOOP;
END $$;
-- Replacing ACL heads must monotonically invalidate old ACL rows.
GRANT UPDATE (acl_revision, body) ON v2.sources TO v2_provision;
GRANT UPDATE (acl_revision, source_acl_revision, expires_at, body, document_revision) ON v2.documents TO v2_provision;
GRANT UPDATE (revision, revoke_epoch, policy_version) ON v2.grant_epochs TO v2_provision;
GRANT EXECUTE ON FUNCTION v2.selected_grant(text,text,text), v2.source_acl_allows(text,text,text,bigint) TO v2_policy;
GRANT EXECUTE ON FUNCTION v2.can_brain(text,text), v2.can_source(text,text,text,bigint),
  v2.can_document(text,text,text,bigint,text,text) TO v2_app;
GRANT SELECT ON v2.brains, v2.sources, v2.documents, v2.memory_versions, v2.chunks, v2.artifacts TO v2_app;
CREATE POLICY brain_read ON v2.brains FOR SELECT TO v2_app USING (v2.can_brain(scope_id, brain_id));
CREATE POLICY source_read ON v2.sources FOR SELECT TO v2_app USING (v2.can_source(scope_id, brain_id, source_id, acl_revision));
CREATE POLICY document_read ON v2.documents FOR SELECT TO v2_app USING (
  v2.can_document(scope_id, brain_id, document_id, document_revision, document_digest));
CREATE POLICY chunk_read ON v2.chunks FOR SELECT TO v2_app USING (
  v2.can_document(scope_id, brain_id, document_id, document_revision, document_digest));

-- A Resource reference is scope-qualified. Its ID must not alias a different Brain.
ALTER TABLE v2.sources ADD UNIQUE (scope_id, source_id);
ALTER TABLE v2.documents ADD UNIQUE (scope_id, document_id);
ALTER TABLE v2.brains ADD UNIQUE (scope_id, brain_id, key_id);
ALTER TABLE v2.artifacts ADD COLUMN key_id v2.id NOT NULL;
ALTER TABLE v2.artifacts ADD FOREIGN KEY (scope_id, brain_id, key_id) REFERENCES v2.brains(scope_id, brain_id, key_id);
ALTER TABLE v2.memory_versions ADD FOREIGN KEY (scope_id,memory_id,brain_id)
  REFERENCES v2.memory_identities(scope_id,memory_id,brain_id);

CREATE INDEX chunks_lexical ON v2.chunks USING gin (lexical);

CREATE FUNCTION v2.can_artifact(row_scope text, target_brain text, target_evidence text, artifact_revision bigint,
  memory_id text, memory_document text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT COALESCE(bool_and(
    d.source_revision = l.source_revision
    AND v2.can_document(d.scope_id, d.brain_id, d.document_id, l.document_revision, l.document_digest, CASE
      WHEN (d.scope_id,d.brain_id,d.document_id) = (row_scope,target_brain,memory_document) THEN memory_id END)
  ) AND bool_or((d.scope_id,d.brain_id) = (row_scope,target_brain)), false)
  FROM v2.artifact_documents l JOIN v2.documents d
    ON (d.scope_id,d.brain_id,d.document_id) = (l.document_scope_id,l.document_brain_id,l.document_id)
  WHERE (l.scope_id,l.brain_id,l.evidence_id,l.revision) = (row_scope,target_brain,target_evidence,artifact_revision)
$$;
ALTER FUNCTION v2.can_artifact(text,text,text,bigint,text,text) OWNER TO v2_policy;
-- Keep the memory-grant overload private to policy code.
CREATE FUNCTION v2.can_artifact(row_scope text, target_brain text, target_evidence text, artifact_revision bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT v2.can_artifact(row_scope,target_brain,target_evidence,artifact_revision,NULL,NULL)
$$;
ALTER FUNCTION v2.can_artifact(text,text,text,bigint) OWNER TO v2_policy;
GRANT EXECUTE ON FUNCTION v2.can_artifact(text,text,text,bigint) TO v2_app;
CREATE POLICY artifact_read ON v2.artifacts FOR SELECT TO v2_app USING (v2.can_artifact(scope_id,brain_id,evidence_id,revision));

-- Every lineage reference must still resolve through the originating document ACL.
-- Unknown and foreign provenance stays hidden until ingestion reconciles it.
CREATE FUNCTION v2.can_memory(row_scope text, target_brain text, target_memory text, target_revision bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT EXISTS (SELECT 1 FROM v2.memory_versions m
    WHERE (m.scope_id,m.brain_id,m.memory_id,m.revision) = (row_scope,target_brain,target_memory,target_revision)
      AND m.expires_at > statement_timestamp()
      AND v2.can_document(row_scope,target_brain,m.document_id,m.document_revision,m.document_digest,target_memory)
      AND NOT EXISTS (SELECT 1 FROM v2.memory_versions dead
        WHERE (dead.scope_id,dead.brain_id,dead.memory_id) = (row_scope,target_brain,target_memory) AND dead.tombstoned)
      AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(
        (m.body->'lineage') || jsonb_build_array(m.body->'contentRef') ||
        CASE WHEN m.body#>>'{verification,status}' = 'verified'
          THEN jsonb_build_array(m.body#>'{verification,evidence}') ELSE '[]'::jsonb END
      ) AS e(ref)
        WHERE NOT EXISTS (SELECT 1 FROM v2.artifacts a
          WHERE (a.scope_id,a.brain_id,a.evidence_id,a.revision::text,a.digest) =
            (row_scope,target_brain,e.ref->>'evidenceId',e.ref->>'revision',e.ref->>'digest')
          AND v2.can_artifact(row_scope,target_brain,a.evidence_id,a.revision,target_memory,m.document_id))))
$$;
ALTER FUNCTION v2.can_memory(text,text,text,bigint) OWNER TO v2_policy;
GRANT EXECUTE ON FUNCTION v2.can_memory(text,text,text,bigint) TO v2_app;
CREATE POLICY memory_read ON v2.memory_versions FOR SELECT TO v2_app
  USING (v2.can_memory(scope_id, brain_id, memory_id, revision));

CREATE FUNCTION v2.acl_epoch_forward() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, v2 AS $$
BEGIN
  IF NEW.acl_revision < OLD.acl_revision THEN
    RAISE EXCEPTION 'ACL revision cannot go backwards' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER source_acl_epoch_forward BEFORE UPDATE ON v2.sources FOR EACH ROW EXECUTE FUNCTION v2.acl_epoch_forward();
CREATE TRIGGER document_acl_epoch_forward BEFORE UPDATE ON v2.documents FOR EACH ROW EXECUTE FUNCTION v2.acl_epoch_forward();

CREATE FUNCTION v2.document_revision_forward() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, v2 AS $$
BEGIN
  IF NEW.document_revision < OLD.document_revision OR (
    NEW.document_revision = OLD.document_revision AND (NEW.body->>'digest') IS DISTINCT FROM (OLD.body->>'digest')
  ) THEN
    RAISE EXCEPTION 'Document replacement requires a new revision' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER document_revision_forward BEFORE UPDATE ON v2.documents
  FOR EACH ROW EXECUTE FUNCTION v2.document_revision_forward();

CREATE FUNCTION v2.grant_epoch_forward() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, v2 AS $$
BEGIN
  IF NEW.revision < OLD.revision OR NEW.revoke_epoch < OLD.revoke_epoch
     OR (NEW.policy_version <> OLD.policy_version AND NEW.revision = OLD.revision) THEN
    RAISE EXCEPTION 'grant authority cannot go backwards' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER grant_epoch_forward BEFORE UPDATE ON v2.grant_epochs FOR EACH ROW EXECUTE FUNCTION v2.grant_epoch_forward();
