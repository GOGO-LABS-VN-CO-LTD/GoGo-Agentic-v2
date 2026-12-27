-- TGP-P1b I4 (#574, tgp1b-i3a-decisions.md ruling 4): the publish review's claimed evidence, read on the publish
-- transaction itself. Before this, requirePlanCritique re-read every schedule ref (and each proof source) through the
-- claimed reader, which opened its own worker transactions (collector, grant lookup, direct input) while the publish
-- transaction held the fences and the Goal head: a nested read that could stall behind a revoke and that needed a
-- third connection. The caller now takes (171,2) shared and the attempt's route keys shared in earlier statements of
-- the publish transaction (held through insertPlan and commit), then calls this definer in a later statement under READ
-- COMMITTED, so it observes every revoke, expiry and tombstone committed before the fences were granted.
-- * telegram_planning_review_evidence (v2_app): the worker's own attempt only (own_attempt), on a `command` session.
--   The refs must be the sealed synthesis turn's own input and snapshot files, each at most once. It requires the live
--   fence and grant set, the direct input's citation authorization (0128 facts, `citation`), and for each file the
--   attempt's exact `caller_evidence_read` grant on the file's Brain, unexpired, the binding's pinned lineage equal to the
--   artifact's complete lineage, every lineage document and source at its pinned revision, ACL heads consistent,
--   unexpired and not tombstoned, and the worker's own current document_acl and source_acl rows on each (I5). Returns the facts and ciphertexts (unwrapped base64: `encode` breaks lines every 76
--   characters) the caller decrypts with the snapshot key and digest-checks, or {"denied": code}. No caller-selected subject, Brain or attempt is accepted.

GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE FUNCTION v2.telegram_planning_review_evidence(target_attempt text, target_plan text, target_grant text, refs jsonb)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  a v2.telegram_planning_attempts;
  turn jsonb;
  claims jsonb;
  direct jsonb := NULL;
  files jsonb := '[]'::jsonb;
  item jsonb;
  b v2.goal_evidence_bindings;
  art v2.artifacts;
  total integer;
  good integer;
  lineage_rows jsonb;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' OR NOT v2.owned(s, 'command') THEN
    RETURN '{"denied":"session"}'::jsonb;
  END IF;
  a := v2.telegram_planning_own_attempt(target_attempt, target_plan, target_grant);
  IF a.attempt_id IS NULL THEN RETURN '{"denied":"attempt"}'::jsonb; END IF;
  IF jsonb_typeof(refs) IS DISTINCT FROM 'array' OR jsonb_array_length(refs) NOT BETWEEN 1 AND 64
     OR (SELECT count(DISTINCT e) FROM jsonb_array_elements(refs) e) <> jsonb_array_length(refs) THEN
    RETURN '{"denied":"refs"}'::jsonb;
  END IF;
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
  FOR item IN SELECT e FROM jsonb_array_elements(refs) e LOOP
    IF item = turn->'input' THEN
      direct := v2.telegram_planning_direct_input_facts(a, 'citation');
      IF direct IS NULL THEN RETURN '{"denied":"direct_input"}'::jsonb; END IF;
      -- The sealed input is the Goal's one input binding now (Brain and exact ref).
      IF direct#>>'{evidence,brain}' IS DISTINCT FROM item->>'brain' OR direct#>'{evidence,ref}' IS DISTINCT FROM item->'ref' THEN
        RETURN '{"denied":"direct_input_ref"}'::jsonb;
      END IF;
      CONTINUE;
    END IF;
    IF NOT (turn->'evidence') @> jsonb_build_array(item) THEN RETURN '{"denied":"refs"}'::jsonb; END IF;
    -- The attempt's exact read grant, on this file's Brain (the signed Brain), unexpired and in the grant set above.
    IF item->>'brain' IS DISTINCT FROM claims#>>'{providerGrantPolicy,brainId}' OR NOT EXISTS (
        SELECT 1 FROM v2.telegram_planning_attempt_grants r JOIN v2.grants g USING (scope_id, grant_id, revision, revoke_epoch)
        WHERE (r.scope_id, r.attempt_id, r.binding) = (s, a.attempt_id, 'caller_evidence_read')
          AND (r.resource_kind, r.resource_id) = ('brain', item->>'brain') AND (g.resource_kind, g.resource_id) = ('brain', item->>'brain')
          AND r.expires_at > clock_timestamp() AND g.expires_at > clock_timestamp()
          AND (g.grantee_actor, g.grantee_principal) = (a.worker_actor, a.worker_principal)
          AND NOT EXISTS (SELECT 1 FROM v2.denials d WHERE (d.scope_id, d.kind, d.target_id) = (s, 'revoke_grant', r.grant_id))) THEN
      RETURN '{"denied":"read_grant"}'::jsonb;
    END IF;
    SELECT * INTO b FROM v2.goal_evidence_bindings x
      WHERE (x.scope_id, x.goal_id, x.artifact_scope_id, x.brain_id, x.evidence_id, x.revision, x.digest)
        = (s, a.goal_id, s, item->>'brain', item#>>'{ref,evidenceId}', (item#>>'{ref,revision}')::bigint, item#>>'{ref,digest}')
        AND x.origin->>'kind' = 'file';
    IF NOT FOUND THEN RETURN '{"denied":"binding"}'::jsonb; END IF;
    SELECT * INTO art FROM v2.artifacts x
      WHERE (x.scope_id, x.brain_id, x.evidence_id, x.revision, x.digest) = (s, b.brain_id, b.evidence_id, b.revision, b.digest);
    IF NOT FOUND THEN RETURN '{"denied":"artifact"}'::jsonb; END IF;
    -- The binding's pinned lineage is the artifact's complete lineage now.
    IF b.lineage IS DISTINCT FROM (SELECT jsonb_agg(to_jsonb(l) ORDER BY l.document_scope_id, l.document_brain_id, l.document_id)
        FROM v2.artifact_documents l WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision) = (s, b.brain_id, b.evidence_id, b.revision)) THEN
      RETURN '{"denied":"lineage"}'::jsonb;
    END IF;
    -- Every lineage row resolves to its pinned document and that document's source, ACL heads consistent, unexpired and
    -- not tombstoned (0128's projection, so the caller's provenance equals the collector's).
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
    -- I5 (tgp1b-i5-scope.md): the worker's own current ACL rows on every lineage document and on its source, at the heads
    -- compared above. ACL writers take recovery_gate FOR UPDATE (guard_policy_change); the caller holds it shared.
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
    files := files || jsonb_build_array(jsonb_build_object('evidence', item, 'origin', b.origin, 'rows', lineage_rows,
      'keyId', art.key_id, 'ciphertext', translate(encode(art.ciphertext, 'base64'), E'\n', '')));
  END LOOP;
  RETURN jsonb_build_object('direct', direct, 'files', files);
END $$;
ALTER FUNCTION v2.telegram_planning_review_evidence(text,text,text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_review_evidence(text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_review_evidence(text,text,text,jsonb) TO v2_app;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
