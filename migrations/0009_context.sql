-- Expose lineage solely for an artifact that already passes the current G1 RLS.
GRANT SELECT ON v2.artifact_documents TO v2_app;
CREATE POLICY context_lineage_read ON v2.artifact_documents FOR SELECT TO v2_app USING (
  v2.can_artifact(scope_id,brain_id,evidence_id,revision)
);

-- Check the exact registered grant under the broker's current read/export binding.
CREATE FUNCTION v2.evidence_grant(row_scope text, grant_key text, grant_revision bigint, grant_epoch bigint,
  resource_type text, resource_key text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT v2.setting('action') IN ('read','export') AND v2.binding(v2.setting('action'))
    AND resource_type IN ('repository','brain','source','document')
    AND v2.live_grant(row_scope, grant_key, grant_revision, grant_epoch,
      v2.setting('actor'), v2.setting('principal'), v2.selected_scope(),
      resource_type, resource_key, v2.setting('action'), v2.setting('purpose'))
$$;
REVOKE ALL ON FUNCTION v2.evidence_grant(text,text,bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.evidence_grant(text,text,bigint,bigint,text,text) TO v2_app;

-- A document grant authorizes this lineage field without granting access to
-- the source record or other documents under that source.
CREATE FUNCTION v2.context_source_digest(row_scope text, target_brain text, target_doc text,
  pinned_revision bigint, pinned_digest text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
  SELECT s.body->>'digest'
  FROM v2.documents d JOIN v2.sources s USING (scope_id,brain_id,source_id,source_revision)
  WHERE (d.scope_id,d.brain_id,d.document_id)=(row_scope,target_brain,target_doc)
    AND v2.can_document(row_scope,target_brain,target_doc,pinned_revision,pinned_digest)
$$;
REVOKE ALL ON FUNCTION v2.context_source_digest(text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.context_source_digest(text,text,text,bigint,text) TO v2_app;

-- PostgreSQL requires schema CREATE for the incoming owner, even when v2_owner
-- runs the transfer. Limit the grant to these transfers in the migration transaction.
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.evidence_grant(text,text,bigint,bigint,text,text) OWNER TO v2_policy;
ALTER FUNCTION v2.context_source_digest(text,text,text,bigint,text) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
