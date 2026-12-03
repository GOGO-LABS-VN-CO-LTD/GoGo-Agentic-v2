-- Existing claims have no pre-lease deadline evidence and keep their task fence.
ALTER TABLE v2.scheduler_claims ADD COLUMN expires_at timestamptz;
ALTER TABLE v2.scheduler_claims ALTER COLUMN expires_at SET DEFAULT (clock_timestamp() + interval '10 minutes');
ALTER TABLE v2.scheduler_claims ADD COLUMN disposition text NOT NULL DEFAULT 'active'
  CHECK (disposition IN ('active', 'abandoned'));
-- A cancellation identifies one request on one task, including after reassignment.
ALTER TABLE v2.g5_attempt_cancellations
  DROP CONSTRAINT g5_attempt_cancellations_scope_id_goal_id_plan_id_task_id_fkey,
  DROP CONSTRAINT g5_attempt_cancellations_scope_id_claim_request_id_fkey;
ALTER TABLE v2.scheduler_claims DROP CONSTRAINT scheduler_claims_pkey;
ALTER TABLE v2.scheduler_claims ADD PRIMARY KEY (scope_id, goal_id, plan_id, task_id, request_id);
-- FORCE RLS hides historical rows from the migration owner. Both tables are
-- already locked ACCESS EXCLUSIVE; these validation policies never commit.
CREATE POLICY validate_claim_identity ON v2.scheduler_claims FOR SELECT TO v2_owner USING (true);
CREATE POLICY validate_claim_identity ON v2.g5_attempt_cancellations FOR SELECT TO v2_owner USING (true);
ALTER TABLE v2.g5_attempt_cancellations ADD CONSTRAINT g5_cancellation_claim_fkey
  FOREIGN KEY (scope_id, goal_id, plan_id, task_id, claim_request_id)
  REFERENCES v2.scheduler_claims (scope_id, goal_id, plan_id, task_id, request_id);
DROP POLICY validate_claim_identity ON v2.g5_attempt_cancellations;
DROP POLICY validate_claim_identity ON v2.scheduler_claims;
CREATE UNIQUE INDEX scheduler_claims_active_task ON v2.scheduler_claims (scope_id, goal_id, plan_id, task_id)
  WHERE disposition = 'active';

REVOKE INSERT ON v2.scheduler_claims FROM v2_app;
GRANT INSERT (scope_id, goal_id, plan_id, task_id, plan_digest, scope_epoch, approval_id, request_id)
  ON v2.scheduler_claims TO v2_app;

CREATE POLICY scheduler_reclaim_claim ON v2.scheduler_claims TO v2_owner
  USING (v2.owned(scope_id, 'dispatch') AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker');
CREATE POLICY scheduler_reclaim_head_read ON v2.goal_heads FOR SELECT TO v2_owner
  USING (v2.owned(scope_id, 'dispatch') AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker');
CREATE POLICY scheduler_reclaim_head_lock ON v2.goal_heads FOR UPDATE TO v2_owner
  USING (v2.owned(scope_id, 'dispatch') AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker')
  WITH CHECK (false);
CREATE POLICY scheduler_reclaim_lease_read ON v2.leases FOR SELECT TO v2_owner
  USING (v2.owned(scope_id, 'dispatch') AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker');

CREATE FUNCTION v2.reassign_scheduler_claim(target_scope text, target_goal v2.id, target_plan v2.id, target_task v2.id,
  expected_digest v2.digest, expected_epoch v2.counter, current_approval v2.id, old_request v2.id, new_request v2.id)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF (v2.owned(target_scope, 'dispatch') AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker') IS NOT TRUE
      OR v2.lock_open_gate(v2.setting('watermark'), v2.setting('head')) IS NOT TRUE THEN
    RAISE EXCEPTION 'scheduler_reclaim_denied' USING ERRCODE = '42501';
  END IF;

  -- The execution lease gate takes a conflicting lock on this same Goal head.
  PERFORM 1 FROM v2.goal_heads
    WHERE (scope_id, goal_id, plan_id, scope_epoch) = (target_scope, target_goal, target_plan, expected_epoch)
      AND admission_open FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  UPDATE v2.scheduler_claims SET disposition = 'abandoned'
  WHERE (scope_id, goal_id, plan_id, task_id, request_id) = (target_scope, target_goal, target_plan, target_task, old_request)
    AND disposition = 'active' AND expires_at <= clock_timestamp()
    AND NOT EXISTS (SELECT 1 FROM v2.leases
      WHERE (scope_id, goal_id, plan_id, task_id) = (target_scope, target_goal, target_plan, target_task));
  IF NOT FOUND THEN RETURN false; END IF;

  INSERT INTO v2.scheduler_claims (scope_id, goal_id, plan_id, task_id, plan_digest, scope_epoch, approval_id, request_id)
  VALUES (target_scope, target_goal, target_plan, target_task, expected_digest, expected_epoch, current_approval, new_request);
  RETURN true;
END
$$;
REVOKE ALL ON FUNCTION v2.reassign_scheduler_claim(text, v2.id, v2.id, v2.id, v2.digest, v2.counter, v2.id, v2.id, v2.id) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.reassign_scheduler_claim(text, v2.id, v2.id, v2.id, v2.digest, v2.counter, v2.id, v2.id, v2.id) TO v2_app;
