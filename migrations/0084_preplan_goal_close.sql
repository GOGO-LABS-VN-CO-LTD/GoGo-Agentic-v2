ALTER TABLE v2.goal_heads ADD COLUMN preplan_close_digest v2.digest;
ALTER TABLE v2.goal_heads ADD CHECK (
  preplan_close_digest IS NULL OR (workflow_key IS NOT NULL AND workflow_lineage IS NOT NULL)
);

CREATE FUNCTION v2.g5_preplan_close_actor(s text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT (session_user = 'g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
    AND v2.owned(s,'command') AND v2.setting('role') = 'owner'
    AND v2.setting('channel') = 'cli' AND v2.setting('purpose') = 'execution') IS TRUE
$$;
REVOKE ALL ON FUNCTION v2.g5_preplan_close_actor(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.g5_preplan_close_actor(text) TO v2_policy;

-- The definer can inspect all six sets for this scope, including work hidden
-- by caller purpose, but receives only the columns used in the check.
GRANT SELECT (scope_id,goal_id,preplan_close_digest), UPDATE (preplan_close_digest) ON v2.goal_heads TO v2_policy;
CREATE POLICY preplan_close_head_read ON v2.goal_heads FOR SELECT TO v2_policy
  USING (pg_trigger_depth() > 0 OR v2.g5_preplan_close_actor(scope_id));
CREATE POLICY preplan_close_head_lock ON v2.goal_heads FOR UPDATE TO v2_policy
  USING (pg_trigger_depth() > 0 OR v2.g5_preplan_close_actor(scope_id))
  WITH CHECK (v2.g5_preplan_close_actor(scope_id));
GRANT SELECT (scope_id,goal_id,owner_actor,owner_id,body) ON v2.goals TO v2_policy;
CREATE POLICY preplan_close_goal_read ON v2.goals FOR SELECT TO v2_policy
  USING (v2.g5_preplan_close_actor(scope_id));

CREATE FUNCTION v2.guard_preplan_close_work() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE close_digest v2.digest;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF (OLD.scope_id, OLD.goal_id) IS NOT DISTINCT FROM (NEW.scope_id, NEW.goal_id) THEN
      RETURN NEW;
    END IF;
  END IF;
  IF NEW.goal_id IS NOT NULL THEN
    SELECT h.preplan_close_digest INTO close_digest FROM v2.goal_heads h
      WHERE (h.scope_id,h.goal_id) = (NEW.scope_id,NEW.goal_id) FOR UPDATE;
    IF close_digest IS NOT NULL THEN
      RAISE EXCEPTION 'preplan_goal_closed' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;

DO $$
DECLARE table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY['plan_versions','usage_reservations','g5_logical_publish_effects',
    'reasoning_segments','pilot_planner_turns','pilot_critic_turns'] LOOP
    EXECUTE format('GRANT SELECT (scope_id,goal_id) ON v2.%I TO v2_policy', table_name);
    EXECUTE format('CREATE POLICY preplan_close_read ON v2.%I FOR SELECT TO v2_policy
      USING (v2.g5_preplan_close_actor(scope_id))', table_name);
    EXECUTE format('CREATE TRIGGER preplan_close_work BEFORE INSERT OR UPDATE OF scope_id,goal_id ON v2.%I
      FOR EACH ROW EXECUTE FUNCTION v2.guard_preplan_close_work()', table_name);
  END LOOP;
END $$;
REVOKE ALL ON FUNCTION v2.guard_preplan_close_work() FROM PUBLIC;

CREATE FUNCTION v2.check_preplan_goal_close(s text, g v2.id, proof_digest v2.digest, closing boolean)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE saved_digest v2.digest;
BEGIN
  IF NOT v2.g5_preplan_close_actor(s) OR proof_digest IS NULL OR closing IS NULL THEN
    RETURN false;
  END IF;

  SELECT h.preplan_close_digest INTO saved_digest FROM v2.goal_heads h JOIN v2.goals goal USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id) = (s,g)
      AND (goal.owner_actor,goal.owner_id) = (v2.setting('actor'),v2.setting('principal'))
      AND goal.body->>'environmentId' = v2.setting('environment')
    FOR UPDATE OF h;
  IF NOT FOUND OR (closing AND saved_digest IS NOT NULL)
    OR (NOT closing AND saved_digest IS DISTINCT FROM proof_digest)
    OR EXISTS (SELECT 1 FROM v2.plan_versions WHERE (scope_id,goal_id) = (s,g))
    OR EXISTS (SELECT 1 FROM v2.usage_reservations WHERE (scope_id,goal_id) = (s,g))
    OR EXISTS (SELECT 1 FROM v2.g5_logical_publish_effects WHERE (scope_id,goal_id) = (s,g))
    OR EXISTS (SELECT 1 FROM v2.reasoning_segments WHERE (scope_id,goal_id) = (s,g))
    OR EXISTS (SELECT 1 FROM v2.pilot_planner_turns WHERE (scope_id,goal_id) = (s,g))
    OR EXISTS (SELECT 1 FROM v2.pilot_critic_turns WHERE (scope_id,goal_id) = (s,g)) THEN
    RETURN false;
  END IF;

  IF closing THEN
    UPDATE v2.goal_heads SET preplan_close_digest = proof_digest WHERE (scope_id,goal_id) = (s,g);
  END IF;
  RETURN true;
END $$;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.guard_preplan_close_work() OWNER TO v2_policy;
ALTER FUNCTION v2.check_preplan_goal_close(text,v2.id,v2.digest,boolean) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.check_preplan_goal_close(text,v2.id,v2.digest,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.check_preplan_goal_close(text,v2.id,v2.digest,boolean) TO v2_app;
