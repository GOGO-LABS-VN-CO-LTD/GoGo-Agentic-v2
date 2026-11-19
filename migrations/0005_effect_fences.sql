ALTER TABLE v2.outbox
  ADD COLUMN claimant_id v2.id,
  ADD COLUMN claim_token uuid,
  ADD COLUMN claim_expires_at timestamptz,
  ADD CHECK ((claimant_id IS NULL) = (claim_token IS NULL)
    AND (claimant_id IS NULL) = (claim_expires_at IS NULL)
    AND (delivered_at IS NULL OR claimant_id IS NULL));
GRANT UPDATE (claimant_id, claim_token, claim_expires_at) ON v2.outbox TO v2_app;

ALTER TABLE v2.leases ADD UNIQUE (scope_id, goal_id, plan_id, task_id, run_id, lease_id, epoch);
ALTER TABLE v2.delivery_attempts
  ADD COLUMN lease_id v2.id,
  ADD COLUMN lease_epoch v2.counter,
  ADD CHECK ((lease_id IS NULL) = (lease_epoch IS NULL)),
  ADD FOREIGN KEY (scope_id, goal_id, plan_id, task_id, run_id, lease_id, lease_epoch)
    REFERENCES v2.leases (scope_id, goal_id, plan_id, task_id, run_id, lease_id, epoch);
CREATE INDEX delivery_attempts_lease ON v2.delivery_attempts (scope_id, lease_id, lease_epoch) WHERE lease_id IS NOT NULL;
ALTER POLICY attempt_append ON v2.delivery_attempts
  WITH CHECK (v2.owned(scope_id, 'dispatch') AND lease_id IS NOT NULL AND lease_epoch IS NOT NULL);

-- Scope the trigger's access even though v2_owner owns these FORCE RLS tables.
CREATE POLICY lease_release_attempts ON v2.delivery_attempts FOR SELECT TO v2_owner
  USING (v2.owned(scope_id, 'command'));
CREATE POLICY lease_release_read_receipts ON v2.effect_receipts FOR SELECT TO v2_owner
  USING (v2.owned(scope_id, 'command'));
CREATE POLICY lease_release_unknown ON v2.effect_receipts FOR INSERT TO v2_owner
  WITH CHECK (v2.owned(scope_id, 'command') AND sequence = 1 AND status = 'unknown');

-- The UPDATE holds the same lease row lock that dispatch and receipt writers use.
CREATE FUNCTION v2.fence_released_lease_attempts() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2 AS $$
BEGIN
  INSERT INTO v2.effect_receipts
    (scope_id, goal_id, plan_id, task_id, run_id, action_id, attempt_id, sequence,
     status, evidence_id, evidence_revision, evidence_digest)
  SELECT a.scope_id, a.goal_id, a.plan_id, a.task_id, a.run_id, a.action_id, a.attempt_id, 1,
    'unknown', a.attempt_id, 1,
    encode(sha256(convert_to(jsonb_build_array(a.body, a.lease_id, a.lease_epoch, 'unknown', 'lease_released')::text,
      'UTF8')), 'hex')
  FROM v2.delivery_attempts a
  WHERE (a.scope_id, a.goal_id, a.plan_id, a.task_id, a.run_id, a.lease_id, a.lease_epoch) =
    (OLD.scope_id, OLD.goal_id, OLD.plan_id, OLD.task_id, OLD.run_id, OLD.lease_id, OLD.epoch)
    AND NOT EXISTS (SELECT 1 FROM v2.effect_receipts r
      WHERE (r.scope_id, r.goal_id, r.plan_id, r.task_id, r.run_id, r.action_id, r.attempt_id) =
        (a.scope_id, a.goal_id, a.plan_id, a.task_id, a.run_id, a.action_id, a.attempt_id));
  RETURN NEW;
END;
$$;

CREATE TRIGGER fence_released_lease_attempts AFTER UPDATE OF state ON v2.leases
  FOR EACH ROW WHEN (OLD.state <> 'released' AND NEW.state = 'released')
  EXECUTE FUNCTION v2.fence_released_lease_attempts();
