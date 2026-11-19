-- NULL preserves pending attempts created before the launch boundary existed.
ALTER TABLE v2.delivery_attempts ADD COLUMN started_at timestamptz,
  ADD CHECK (started_at IS NULL OR (lease_id IS NOT NULL AND lease_epoch IS NOT NULL));
ALTER POLICY attempt_append ON v2.delivery_attempts
  WITH CHECK (v2.owned(scope_id, 'dispatch') AND lease_id IS NOT NULL AND lease_epoch IS NOT NULL AND started_at IS NULL);
CREATE POLICY attempt_start ON v2.delivery_attempts FOR UPDATE TO v2_app
  USING (v2.owned(scope_id, 'dispatch') AND started_at IS NULL)
  WITH CHECK (v2.owned(scope_id, 'dispatch') AND started_at IS NOT NULL);
GRANT UPDATE (started_at) ON v2.delivery_attempts TO v2_app;
