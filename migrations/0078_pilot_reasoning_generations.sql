-- The workflow revision identifies a planning generation. Attempts within it
-- keep their existing IDs and receipts.
ALTER TABLE v2.pilot_planning_envelopes DROP CONSTRAINT pilot_planning_envelopes_pkey,
  ADD PRIMARY KEY (scope_id, goal_id, revision);
ALTER TABLE v2.pilot_critique_runs DROP CONSTRAINT pilot_critique_runs_pkey,
  ADD PRIMARY KEY (scope_id, goal_id, revision);

DROP INDEX v2.pilot_planner_live_turn;
DROP INDEX v2.pilot_planner_attempt;
CREATE UNIQUE INDEX pilot_planner_live_turn ON v2.pilot_planner_turns (scope_id, goal_id, revision)
  WHERE dispatch_state IS DISTINCT FROM 'absent';
CREATE UNIQUE INDEX pilot_planner_attempt ON v2.pilot_planner_turns (scope_id, goal_id, revision, attempt);

DROP INDEX v2.pilot_critic_live_turn;
DROP INDEX v2.pilot_critic_attempt;
CREATE UNIQUE INDEX pilot_critic_live_turn ON v2.pilot_critic_turns (scope_id, goal_id, plan_digest, slot)
  WHERE dispatch_state IS DISTINCT FROM 'absent';
CREATE UNIQUE INDEX pilot_critic_attempt ON v2.pilot_critic_turns (scope_id, goal_id, plan_digest, slot, attempt);

ALTER TABLE v2.pilot_critique_outbox ADD COLUMN plan_id v2.id;
GRANT INSERT (plan_id) ON v2.pilot_critique_outbox TO v2_app;
