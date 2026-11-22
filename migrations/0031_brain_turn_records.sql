-- Durable BrainRecord audit (ADR 0004: a receipt per Brain call; docs/brain-port.md F-04).
-- One append-only row per reasoning invocation and participant, written by the reasoning worker through the same
-- broker and database as the reasoning path, before the turn uses its Brain outcome. The row carries IDs, digests
-- and receipts only: no query, source text or provider error.
CREATE TABLE v2.brain_turn_records (
  scope_id text NOT NULL REFERENCES v2.scopes(scope_id),
  goal_id v2.id NOT NULL,
  workflow_id text NOT NULL CHECK (length(workflow_id) BETWEEN 1 AND 256),
  run_id text NOT NULL CHECK (length(run_id) BETWEEN 1 AND 256),
  activity_id text NOT NULL CHECK (length(activity_id) BETWEEN 1 AND 256),
  attempt integer NOT NULL CHECK (attempt > 0),
  participant_id v2.id NOT NULL,
  delivery_attempt_id v2.id NOT NULL,
  outcome text NOT NULL CHECK (outcome IN ('none', 'ok', 'denied', 'context_recovery_required')),
  -- IS NOT DISTINCT FROM yields FALSE, never NULL, when kind is missing or JSON null, so CHECK rejects the row.
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object' AND body->>'kind' IS NOT DISTINCT FROM outcome),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_id, goal_id, workflow_id, run_id, activity_id, attempt, participant_id)
);
CREATE INDEX brain_turn_records_participant ON v2.brain_turn_records (scope_id, goal_id, participant_id, recorded_at);
ALTER TABLE v2.brain_turn_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_turn_records FORCE ROW LEVEL SECURITY;
CREATE POLICY brain_turn_record_write ON v2.brain_turn_records FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id, 'command'));
CREATE POLICY brain_turn_record_read ON v2.brain_turn_records FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'command') OR v2.owned(scope_id, 'goal_read'));
-- Append-only: no UPDATE or DELETE for any runtime role.
GRANT SELECT, INSERT ON v2.brain_turn_records TO v2_app;
