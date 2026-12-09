CREATE OR REPLACE FUNCTION v2.run_checkpoint_owner(target_scope text, target_goal text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2 AS $$
  SELECT v2.owned(target_scope, 'goal_read')
    AND target_goal = v2.setting('checkpoint_goal')
    AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'cli'
    AND v2.setting('purpose') = 'planning'
    AND EXISTS (
      SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id) = (target_scope,target_goal)
        AND (g.owner_actor,g.owner_id) = (v2.setting('actor'),v2.setting('principal'))
        AND g.body->>'environmentId' = v2.setting('environment')
    )
$$;
