ALTER TABLE v2.goal_heads
  ADD COLUMN workflow_block jsonb,
  ADD COLUMN workflow_resume_sequence v2.counter;
GRANT UPDATE (workflow_block, workflow_resume_sequence) ON v2.goal_heads TO v2_app;

ALTER TABLE v2.outbox DROP CONSTRAINT outbox_delivery_channel_check;
ALTER TABLE v2.outbox ADD CONSTRAINT outbox_delivery_channel_check
  CHECK (delivery_channel IN ('events', 'reasoning-notice', 'workflow-notice'));
