CREATE FUNCTION v2.v1_import_owner(target_scope text, target_goal v2.id) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2 AS $$
  SELECT v2.owned(target_scope, 'command') AND v2.setting('role') = 'owner'
    AND v2.setting('channel') <> 'worker' AND EXISTS (
      SELECT 1 FROM v2.goals g WHERE (g.scope_id, g.goal_id) = (target_scope, target_goal)
        AND g.owner_id = v2.setting('principal') AND g.owner_actor = v2.setting('actor')
    )
$$;
GRANT EXECUTE ON FUNCTION v2.v1_import_owner(text, v2.id) TO v2_app;

CREATE POLICY v1_import_history_insert ON v2.v1_import_history FOR INSERT TO v2_app
  WITH CHECK (v2.v1_import_owner(scope_id, goal_id));
CREATE POLICY v1_import_history_update ON v2.v1_import_history FOR UPDATE TO v2_app
  USING (v2.v1_import_owner(scope_id, goal_id))
  WITH CHECK (v2.v1_import_owner(scope_id, goal_id));
GRANT INSERT, UPDATE (receipt) ON v2.v1_import_history TO v2_app;
