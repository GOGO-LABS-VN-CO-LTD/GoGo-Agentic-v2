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

-- One frozen query per Brain partition per Goal. body = {search, refs}; re-freezing is a later slice.
CREATE TABLE v2.brain_turn_snapshots (
  scope_id text NOT NULL REFERENCES v2.scopes(scope_id),
  goal_id v2.id NOT NULL,
  brain_scope_id text NOT NULL CHECK (length(brain_scope_id) BETWEEN 1 AND 512),
  brain_id v2.id NOT NULL,
  purpose v2.id NOT NULL,
  body jsonb NOT NULL CONSTRAINT brain_turn_snapshot_body CHECK (CASE
    WHEN jsonb_typeof(body) <> 'object' THEN false
    WHEN NOT (body ?& ARRAY['search', 'refs']) THEN false
    WHEN jsonb_typeof(body->'search') <> 'object' OR jsonb_typeof(body->'refs') <> 'array' THEN false
    ELSE (body->'search') ?& ARRAY['text', 'mode', 'limit']
      AND jsonb_typeof(body->'search'->'text') = 'string'
      AND jsonb_typeof(body->'search'->'mode') = 'string'
      AND jsonb_typeof(body->'search'->'limit') = 'number'
      AND jsonb_array_length(body->'refs') BETWEEN 1 AND 64
  END),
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
