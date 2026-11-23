-- G4 S6a-2 (design Revision 3.9 (a)): the trusted classification of a Goal's evidence refs and its frozen Brain partitions.
-- Whoever admits a ref to a Goal's evidence set writes its origin in the same transaction. Both classes are positive rows:
-- a ref with no row, or a row this context cannot see, counts as Brain-derived. Rows are append-only.
CREATE TABLE v2.goal_evidence_origins (
  scope_id text NOT NULL REFERENCES v2.scopes(scope_id),
  goal_id v2.id NOT NULL,
  evidence_scope_id text NOT NULL CHECK (length(evidence_scope_id) BETWEEN 1 AND 512),
  brain_id v2.id NOT NULL,
  evidence_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  digest v2.digest NOT NULL,
  origin text NOT NULL CHECK (origin IN ('direct', 'brain_retrieval')),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, goal_id, evidence_scope_id, brain_id, evidence_id, revision)
);
ALTER TABLE v2.goal_evidence_origins ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.goal_evidence_origins FORCE ROW LEVEL SECURITY;
CREATE POLICY goal_evidence_origin_write ON v2.goal_evidence_origins FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id, 'command'));
CREATE POLICY goal_evidence_origin_read ON v2.goal_evidence_origins FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') OR v2.owned(scope_id, 'goal_read'));
-- Append-only: no UPDATE or DELETE for any runtime role.
GRANT SELECT, INSERT ON v2.goal_evidence_origins TO v2_app;

-- Keep the append-only body readable by PartitionBody (EvidenceQuerySchema and ScopedEvidence).
CREATE FUNCTION v2.valid_brain_snapshot_body(body jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  id_pattern CONSTANT text := '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$';
  search jsonb := body->'search';
  query_text text;
  query_limit numeric;
  item jsonb;
  scope jsonb;
  ref jsonb;
  revision numeric;
BEGIN
  IF jsonb_typeof(body) <> 'object' OR jsonb_typeof(search) IS DISTINCT FROM 'object'
      OR jsonb_typeof(body->'refs') IS DISTINCT FROM 'array' THEN
    RETURN false;
  END IF;
  IF body - ARRAY['search','refs'] <> '{}' OR search - ARRAY['text','mode','limit'] <> '{}'
      OR jsonb_typeof(search->'text') IS DISTINCT FROM 'string'
      OR jsonb_typeof(search->'mode') IS DISTINCT FROM 'string' OR (search->>'mode') COLLATE "C" !~ id_pattern
      OR jsonb_typeof(search->'limit') IS DISTINCT FROM 'number'
      OR jsonb_array_length(body->'refs') NOT BETWEEN 1 AND 64 THEN
    RETURN false;
  END IF;

  -- EvidenceQuerySchema trims ECMAScript whitespace and counts the remaining Unicode code points.
  query_text := btrim(search->>'text', U&'\0009\000A\000B\000C\000D\0020\00A0\1680\2000\2001\2002\2003\2004\2005' ||
      U&'\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000\FEFF');
  query_limit := (search->>'limit')::numeric;
  IF length(query_text) NOT BETWEEN 1 AND 8192
      OR query_limit NOT BETWEEN 1 AND 64 OR query_limit <> trunc(query_limit) THEN
    RETURN false;
  END IF;

  FOR item IN SELECT value FROM jsonb_array_elements(body->'refs') LOOP
    scope := item->'scope';
    ref := item->'ref';
    IF jsonb_typeof(item) <> 'object' OR jsonb_typeof(scope) IS DISTINCT FROM 'object'
        OR jsonb_typeof(ref) IS DISTINCT FROM 'object' THEN
      RETURN false;
    END IF;
    IF item - ARRAY['scope','brain','ref'] <> '{}' OR ref - ARRAY['evidenceId','revision','digest'] <> '{}'
        OR jsonb_typeof(item->'brain') IS DISTINCT FROM 'string' OR (item->>'brain') COLLATE "C" !~ id_pattern
        OR jsonb_typeof(ref->'evidenceId') IS DISTINCT FROM 'string' OR (ref->>'evidenceId') COLLATE "C" !~ id_pattern
        OR jsonb_typeof(ref->'digest') IS DISTINCT FROM 'string' OR (ref->>'digest') COLLATE "C" !~ '^[0-9a-f]{64}$'
        OR jsonb_typeof(ref->'revision') IS DISTINCT FROM 'number' THEN
      RETURN false;
    END IF;
    revision := (ref->>'revision')::numeric;
    IF revision NOT BETWEEN 0 AND 9007199254740991 OR revision <> trunc(revision) THEN RETURN false; END IF;

    IF scope->'version' IS DISTINCT FROM '1'::jsonb THEN RETURN false; END IF;
    CASE scope->>'kind'
      WHEN 'personal_domain' THEN
        IF NOT (scope ? 'personalDomainId') OR scope - ARRAY['version','kind','personalDomainId'] <> '{}' THEN
          RETURN false;
        END IF;
      WHEN 'organization' THEN
        IF NOT (scope ? 'organizationId') OR (scope ? 'productId' AND NOT (scope ? 'workspaceId'))
            OR scope - ARRAY['version','kind','organizationId','workspaceId','productId'] <> '{}' THEN
          RETURN false;
        END IF;
      ELSE RETURN false;
    END CASE;
    IF EXISTS (SELECT FROM jsonb_each(scope - ARRAY['version','kind']) AS field
        WHERE jsonb_typeof(field.value) <> 'string' OR (field.value #>> '{}') COLLATE "C" !~ id_pattern) THEN
      RETURN false;
    END IF;
  END LOOP;
  RETURN true;
END
$$;
GRANT EXECUTE ON FUNCTION v2.valid_brain_snapshot_body(jsonb) TO v2_app;

-- One frozen query per Brain partition per Goal. body = {search, refs}; re-freezing is a later slice.
CREATE TABLE v2.brain_turn_snapshots (
  scope_id text NOT NULL REFERENCES v2.scopes(scope_id),
  goal_id v2.id NOT NULL,
  brain_scope_id text NOT NULL CHECK (length(brain_scope_id) BETWEEN 1 AND 512),
  brain_id v2.id NOT NULL,
  purpose v2.id NOT NULL,
  body jsonb NOT NULL CONSTRAINT brain_turn_snapshot_body CHECK (v2.valid_brain_snapshot_body(body)),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, goal_id, brain_scope_id, brain_id)
);
ALTER TABLE v2.brain_turn_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_turn_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY brain_turn_snapshot_write ON v2.brain_turn_snapshots FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id, 'command'));
CREATE POLICY brain_turn_snapshot_read ON v2.brain_turn_snapshots FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') OR v2.owned(scope_id, 'goal_read'));
-- Append-only: no UPDATE or DELETE for any runtime role.
GRANT SELECT, INSERT ON v2.brain_turn_snapshots TO v2_app;
