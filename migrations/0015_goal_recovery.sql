ALTER TABLE v2.goal_heads
  ADD COLUMN recovery_generation v2.counter NOT NULL DEFAULT 0,
  ADD COLUMN recovery_readback uuid;
GRANT UPDATE (recovery_generation, recovery_readback) ON v2.goal_heads TO v2_app;

-- NULL preserves pre-upgrade rows. A running row without a generation is
-- an unresolved holder and cannot be acquired by the new workflow.
ALTER TABLE v2.reasoning_segments ADD COLUMN claim_generation v2.counter;
GRANT UPDATE (claim_generation) ON v2.reasoning_segments TO v2_app;

ALTER TABLE v2.outbox ADD COLUMN recovery_incident uuid,
  ADD COLUMN recovery_notice_event_id text;
CREATE UNIQUE INDEX one_goal_recovery_notice
  ON v2.outbox (scope_id, goal_id, recovery_incident) WHERE recovery_incident IS NOT NULL;
