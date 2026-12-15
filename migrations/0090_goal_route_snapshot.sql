-- Existing snapshots were created by a worker and already sealed the challenger.
ALTER TABLE v2.goal_reasoning_defaults ADD COLUMN critic_sealed boolean NOT NULL DEFAULT true;

CREATE POLICY reasoning_defaults_owner_seed ON v2.goal_reasoning_defaults FOR INSERT TO v2_app
  WITH CHECK (NOT critic_sealed AND v2.owned(scope_id,'command') AND v2.setting('role')='owner'
    AND v2.setting('channel')='cli' AND EXISTS (
      SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)
        =(goal_reasoning_defaults.scope_id,goal_reasoning_defaults.goal_id,v2.setting('actor'),v2.setting('principal'))
    ));

GRANT UPDATE (critic_sealed) ON v2.goal_reasoning_defaults TO v2_app;
CREATE POLICY reasoning_defaults_seal ON v2.goal_reasoning_defaults FOR UPDATE TO v2_app
  USING (NOT critic_sealed AND v2.owned(scope_id,'dispatch') AND v2.setting('role')='service' AND v2.setting('channel')='worker')
  WITH CHECK (critic_sealed AND v2.owned(scope_id,'dispatch') AND v2.setting('role')='service' AND v2.setting('channel')='worker');

-- The 0089 worker omits critic_sealed and uses ON CONFLICT DO NOTHING.
-- It holds the Goal lock, so seal the Owner's snapshot before conflict handling.
CREATE FUNCTION v2.seal_existing_goal_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  UPDATE v2.goal_reasoning_defaults SET critic_sealed=true
    WHERE (scope_id,goal_id)=(NEW.scope_id,NEW.goal_id) AND NOT critic_sealed;
  RETURN NEW;
END;
$$;
CREATE TRIGGER seal_existing_goal_snapshot BEFORE INSERT ON v2.goal_reasoning_defaults
  FOR EACH ROW WHEN (NEW.critic_sealed) EXECUTE FUNCTION v2.seal_existing_goal_snapshot();
