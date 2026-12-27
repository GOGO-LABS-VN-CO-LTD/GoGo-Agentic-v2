-- TGP-P1b I6c-2 (#574, tgp1b-i6c2-schedule.md §1): the claimed critique schedule's evidence metadata, read by the critique
-- attester on its own attested transaction (the commissioned worker's session, `command`, held from authorize to the
-- attested write). No bytes leave PostgreSQL: the same lineage rows 0129 reads, without ciphertext, so the attester
-- rebuilds each item's provenance (lineageObservation) and the schedule's manifest digest and min freshUntil exactly as
-- the worker's export computes them.
-- * telegram_planning_schedule_evidence (v2_app): the worker's own attempt only (own_attempt), READ COMMITTED, `command`
--   session. It requires the live fence and grant set; the signed launcher of the role registered and enabled now
--   (0127 binding facts; the export destination); the direct input's signed use for the role (0128 facts: Owner
--   authorization live, not revoked); for each sealed snapshot file of the synthesis turn the attempt's exact
--   `caller_evidence_export` grant (export/verify) on the signed Brain, unexpired and not revoked, the binding's pinned
--   lineage equal to the artifact's complete lineage, every lineage document and source at its pinned revision, ACL
--   heads consistent, unexpired and not tombstoned, and the worker's own current document_acl and source_acl rows.
--   Returns the sealed turn's input and files (turn order) with their lineage rows, or {"denied": code}.

GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE FUNCTION v2.telegram_planning_schedule_evidence(target_attempt text, target_plan text, target_grant text, target_role text)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  a v2.telegram_planning_attempts;
  turn jsonb;
  claims jsonb;
  facts jsonb;
  direct jsonb;
  files jsonb := '[]'::jsonb;
  item jsonb;
  b v2.goal_evidence_bindings;
  total integer;
  good integer;
  lineage_rows jsonb;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' OR NOT v2.owned(s, 'command') THEN
    RETURN '{"denied":"session"}'::jsonb;
  END IF;
  IF target_role IS DISTINCT FROM 'synthesis' AND target_role IS DISTINCT FROM 'challenger' THEN
    RETURN '{"denied":"role"}'::jsonb;
  END IF;
  a := v2.telegram_planning_own_attempt(target_attempt, target_plan, target_grant);
  IF a.attempt_id IS NULL THEN RETURN '{"denied":"attempt"}'::jsonb; END IF;
  IF coalesce(v2.telegram_planning_fence(a, v2.g5_canonical_digest(v2.telegram_planning_grant_pins(a))), 'unclaimable') <> 'live'
     OR v2.telegram_planning_grant_set_state(a) <> 'live' THEN
    RETURN '{"denied":"fence"}'::jsonb;
  END IF;
  SELECT t.body INTO turn FROM v2.telegram_planning_turns t WHERE (t.scope_id, t.attempt_id, t.slot) = (s, a.attempt_id, 'synthesis');
  IF turn IS NULL THEN RETURN '{"denied":"turn"}'::jsonb; END IF;
  SELECT m.body->'claims' INTO claims FROM v2.telegram_planning_manifests m
    WHERE (m.environment_id, m.route_id, m.revision, m.manifest_digest, m.scope_id)
      = (a.environment_id, a.route_id, a.manifest_revision, a.manifest_digest, a.scope_id);
  IF claims IS NULL THEN RETURN '{"denied":"manifest"}'::jsonb; END IF;
  -- The export destination: the role's signed launcher, registered and enabled now, in the open budget window.
  facts := v2.telegram_planning_binding_facts(a.attempt_id, a.plan_id, a.grant_id);
  IF facts IS NULL OR facts#>ARRAY['launchers', target_role] IS NULL
     OR facts#>ARRAY['launchers', target_role] IS DISTINCT FROM claims#>ARRAY['providerGrantPolicy', 'launchers', target_role] THEN
    RETURN '{"denied":"destination"}'::jsonb;
  END IF;
  direct := v2.telegram_planning_direct_input_facts(a, target_role);
  IF direct IS NULL THEN RETURN '{"denied":"direct_input"}'::jsonb; END IF;
  IF direct#>>'{evidence,brain}' IS DISTINCT FROM turn#>>'{input,brain}' OR direct#>'{evidence,ref}' IS DISTINCT FROM turn#>'{input,ref}' THEN
    RETURN '{"denied":"direct_input_ref"}'::jsonb;
  END IF;
  IF jsonb_typeof(turn->'evidence') IS DISTINCT FROM 'array' OR jsonb_array_length(turn->'evidence') NOT BETWEEN 1 AND 63 THEN
    RETURN '{"denied":"refs"}'::jsonb;
  END IF;
  FOR item IN SELECT e FROM jsonb_array_elements(turn->'evidence') WITH ORDINALITY AS x(e, n) ORDER BY n LOOP
    -- The attempt's exact export grant (export/verify), on this file's Brain (the signed Brain), unexpired, not revoked.
    IF item->>'brain' IS DISTINCT FROM claims#>>'{providerGrantPolicy,brainId}' OR NOT EXISTS (
        SELECT 1 FROM v2.telegram_planning_attempt_grants r JOIN v2.grants g USING (scope_id, grant_id, revision, revoke_epoch)
        WHERE (r.scope_id, r.attempt_id, r.binding) = (s, a.attempt_id, 'caller_evidence_export')
          AND (r.resource_kind, r.resource_id) = ('brain', item->>'brain') AND (g.resource_kind, g.resource_id) = ('brain', item->>'brain')
          AND (g.action::text, g.purpose::text) = ('export', 'verify')
          AND r.expires_at > clock_timestamp() AND g.expires_at > clock_timestamp()
          AND (g.grantee_actor, g.grantee_principal) = (a.worker_actor, a.worker_principal)
          AND NOT EXISTS (SELECT 1 FROM v2.denials d WHERE (d.scope_id, d.kind, d.target_id) = (s, 'revoke_grant', r.grant_id))) THEN
      RETURN '{"denied":"export_grant"}'::jsonb;
    END IF;
    SELECT * INTO b FROM v2.goal_evidence_bindings x
      WHERE (x.scope_id, x.goal_id, x.artifact_scope_id, x.brain_id, x.evidence_id, x.revision, x.digest)
        = (s, a.goal_id, s, item->>'brain', item#>>'{ref,evidenceId}', (item#>>'{ref,revision}')::bigint, item#>>'{ref,digest}')
        AND x.origin->>'kind' = 'file';
    IF NOT FOUND THEN RETURN '{"denied":"binding"}'::jsonb; END IF;
    IF NOT EXISTS (SELECT 1 FROM v2.artifacts x
        WHERE (x.scope_id, x.brain_id, x.evidence_id, x.revision, x.digest) = (s, b.brain_id, b.evidence_id, b.revision, b.digest)) THEN
      RETURN '{"denied":"artifact"}'::jsonb;
    END IF;
    IF b.lineage IS DISTINCT FROM (SELECT jsonb_agg(to_jsonb(l) ORDER BY l.document_scope_id, l.document_brain_id, l.document_id)
        FROM v2.artifact_documents l WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision) = (s, b.brain_id, b.evidence_id, b.revision)) THEN
      RETURN '{"denied":"lineage"}'::jsonb;
    END IF;
    SELECT count(*), count(d.document_id), jsonb_agg(jsonb_build_object('body', d.body, 'document_revision', d.document_revision,
        'acl_revision', d.acl_revision, 'expires_at', d.expires_at, 'source_digest', src.body->>'digest')
        ORDER BY l.document_scope_id, l.document_brain_id, l.document_id)
      INTO total, good, lineage_rows
      FROM v2.artifact_documents l
      LEFT JOIN v2.documents d
        ON (d.scope_id, d.brain_id, d.document_id, d.document_revision, d.document_digest)
         = (l.document_scope_id, l.document_brain_id, l.document_id, l.document_revision, l.document_digest)
        AND d.expires_at > clock_timestamp()
        AND NOT EXISTS (SELECT 1 FROM v2.denials t
          WHERE (t.scope_id, t.kind, t.brain_id, t.target_id) = (d.scope_id, 'tombstone_document', d.brain_id, d.document_id))
        AND EXISTS (SELECT 1 FROM v2.sources q
          WHERE (q.scope_id, q.brain_id, q.source_id, q.source_revision) = (d.scope_id, d.brain_id, d.source_id, d.source_revision)
            AND q.acl_revision = d.source_acl_revision)
      LEFT JOIN v2.sources src
        ON (src.scope_id, src.brain_id, src.source_id, src.source_revision) = (d.scope_id, d.brain_id, d.source_id, d.source_revision)
      WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision) = (s, b.brain_id, b.evidence_id, b.revision);
    IF total = 0 OR good <> total THEN RETURN '{"denied":"document"}'::jsonb; END IF;
    IF EXISTS (SELECT 1 FROM v2.artifact_documents l JOIN v2.documents d
          ON (d.scope_id, d.brain_id, d.document_id) = (l.document_scope_id, l.document_brain_id, l.document_id)
        WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision) = (s, b.brain_id, b.evidence_id, b.revision)
          AND NOT EXISTS (SELECT 1 FROM v2.document_acl da
            WHERE (da.scope_id, da.brain_id, da.document_id, da.acl_revision) = (d.scope_id, d.brain_id, d.document_id, d.acl_revision)
              AND (da.grantee_scope, da.actor_id::text, da.principal_id::text) = (s, a.worker_actor::text, a.worker_principal::text))) THEN
      RETURN '{"denied":"document_acl"}'::jsonb;
    END IF;
    IF EXISTS (SELECT 1 FROM v2.artifact_documents l JOIN v2.documents d
          ON (d.scope_id, d.brain_id, d.document_id) = (l.document_scope_id, l.document_brain_id, l.document_id)
        WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision) = (s, b.brain_id, b.evidence_id, b.revision)
          AND NOT EXISTS (SELECT 1 FROM v2.source_acl sa
            WHERE (sa.scope_id, sa.brain_id, sa.source_id, sa.acl_revision) = (d.scope_id, d.brain_id, d.source_id, d.source_acl_revision)
              AND (sa.grantee_scope, sa.actor_id::text, sa.principal_id::text) = (s, a.worker_actor::text, a.worker_principal::text))) THEN
      RETURN '{"denied":"source_acl"}'::jsonb;
    END IF;
    files := files || jsonb_build_array(jsonb_build_object('evidence', item, 'origin', b.origin, 'rows', lineage_rows));
  END LOOP;
  -- Metadata only: the direct input's ref, origin and lineage rows; never the Goal's content.
  RETURN jsonb_build_object('input', turn->'input', 'direct', jsonb_build_object('evidence', direct->'evidence', 'origin', direct->'origin',
    'rows', direct->'rows'), 'files', files);
END $$;
ALTER FUNCTION v2.telegram_planning_schedule_evidence(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_schedule_evidence(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_schedule_evidence(text,text,text,text) TO v2_app;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
