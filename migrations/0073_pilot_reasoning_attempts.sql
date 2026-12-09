-- A legacy turn has no dispatch marker. Its outcome is unknown until authenticated readback.
ALTER TABLE v2.pilot_planner_turns DROP CONSTRAINT pilot_planner_turns_pkey,
  DROP CONSTRAINT pilot_planner_turns_scope_id_invocation_id_key,
  ADD PRIMARY KEY (scope_id,invocation_id),
  ADD COLUMN attempt v2.counter,
  ADD COLUMN granted_at timestamptz,
  ADD COLUMN dispatch_state text,
  ADD CHECK ((attempt IS NULL AND granted_at IS NULL AND dispatch_state IS NULL)
    OR (attempt IS NOT NULL AND attempt > 0 AND granted_at IS NOT NULL AND granted_at = started_at
      AND dispatch_state IS NOT NULL AND dispatch_state IN ('pending','dispatched','absent')));
CREATE UNIQUE INDEX pilot_planner_live_turn ON v2.pilot_planner_turns (scope_id,goal_id)
  WHERE dispatch_state IS DISTINCT FROM 'absent';
CREATE UNIQUE INDEX pilot_planner_attempt ON v2.pilot_planner_turns (scope_id,goal_id,attempt);

ALTER TABLE v2.pilot_critic_turns DROP CONSTRAINT pilot_critic_turns_pkey,
  DROP CONSTRAINT pilot_critic_turns_scope_id_invocation_id_key,
  ADD PRIMARY KEY (scope_id,invocation_id),
  ADD COLUMN attempt v2.counter,
  ADD COLUMN granted_at timestamptz,
  ADD COLUMN dispatch_state text,
  ADD CHECK ((attempt IS NULL AND granted_at IS NULL AND dispatch_state IS NULL)
    OR (attempt IS NOT NULL AND attempt > 0 AND granted_at IS NOT NULL AND granted_at = started_at
      AND dispatch_state IS NOT NULL AND dispatch_state IN ('pending','dispatched','absent')));
CREATE UNIQUE INDEX pilot_critic_live_turn ON v2.pilot_critic_turns (scope_id,goal_id,slot)
  WHERE dispatch_state IS DISTINCT FROM 'absent';
CREATE UNIQUE INDEX pilot_critic_attempt ON v2.pilot_critic_turns (scope_id,goal_id,slot,attempt);

CREATE FUNCTION v2.guard_pilot_dispatch_state() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,v2 AS $$
BEGIN
  IF current_user='v2_app' AND (
      (TG_OP='INSERT' AND NEW.dispatch_state IS DISTINCT FROM 'pending' AND NEW.dispatch_state IS NOT NULL)
      OR (TG_OP='UPDATE' AND OLD.dispatch_state IS DISTINCT FROM NEW.dispatch_state AND (
        OLD.dispatch_state IS DISTINCT FROM 'pending'
          OR NEW.dispatch_state IS NULL OR NEW.dispatch_state NOT IN ('dispatched','absent')
          OR (NEW.dispatch_state='dispatched' AND (OLD.lease_expires_at <= clock_timestamp()
              OR OLD.observation IS NOT NULL))
          OR (NEW.dispatch_state='absent' AND (OLD.lease_expires_at > clock_timestamp()
              OR OLD.observation IS NOT NULL))))
      OR (NEW.dispatch_state = 'absent' AND NEW.observation IS NOT NULL)
    ) THEN
    RAISE EXCEPTION 'pilot_dispatch_state_conflict' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER pilot_planner_dispatch_state BEFORE INSERT OR UPDATE ON v2.pilot_planner_turns
  FOR EACH ROW EXECUTE FUNCTION v2.guard_pilot_dispatch_state();
CREATE TRIGGER pilot_critic_dispatch_state BEFORE INSERT OR UPDATE ON v2.pilot_critic_turns
  FOR EACH ROW EXECUTE FUNCTION v2.guard_pilot_dispatch_state();
GRANT UPDATE (dispatch_state) ON v2.pilot_planner_turns, v2.pilot_critic_turns TO v2_app;
GRANT INSERT (attempt,granted_at,dispatch_state) ON v2.pilot_critic_turns TO v2_app;
