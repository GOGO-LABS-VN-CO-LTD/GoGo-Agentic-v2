-- NULL leaves older and non-G5 leases without evidence of an undispatched launch.
ALTER TABLE v2.leases ADD COLUMN launch_intent v2.id, ADD COLUMN launch_started boolean NOT NULL DEFAULT false,
  ADD CHECK (NOT launch_started OR launch_intent IS NOT NULL);
GRANT UPDATE (launch_started) ON v2.leases TO v2_app;

-- G5 GitHub delivery is not a metered provider invocation. Keep the existing
-- action and lease foreign keys, and keep usage reservations mandatory elsewhere.
ALTER TABLE v2.action_intents ALTER COLUMN invocation_id DROP NOT NULL,
  ADD CHECK (invocation_id IS NOT NULL OR body->>'kind' IS NOT DISTINCT FROM 'g5_publish');
ALTER TABLE v2.delivery_attempts ALTER COLUMN invocation_id DROP NOT NULL,
  ADD CHECK (invocation_id IS NOT NULL OR (body->>'kind' IS NOT DISTINCT FROM 'g5_publish'
    AND lease_id IS NOT NULL AND lease_epoch IS NOT NULL));
