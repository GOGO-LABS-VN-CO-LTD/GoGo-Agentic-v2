-- Serialize authorship with revocation, including idempotent replay after a lost reply.
GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE OR REPLACE FUNCTION v2.record_telegram_planning_author(target_turn text, author_body jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  st v2.telegram_planning_starts;
  t v2.telegram_planning_turns;
  a v2.telegram_planning_attempts;
  bot text;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN RETURN false; END IF;
  SELECT * INTO t FROM v2.telegram_planning_turns x WHERE (x.scope_id, x.turn_id) = (s, target_turn);
  IF NOT FOUND OR t.role IS DISTINCT FROM 'synthesis' THEN RETURN false; END IF;
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.attempt_id) = (s, t.attempt_id);
  SELECT r.bot_id INTO bot FROM v2.telegram_intake_routes r WHERE r.route_id = a.route_id;
  IF bot IS NULL THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock_shared(171, 2);
  -- I5: the gate row shared before the route keys; every liveness read below is a later READ COMMITTED statement.
  IF v2.lock_claimed_dispatch_gate() IS NOT TRUE THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-manifest:' || a.environment_id || ':' || a.route_id, 0));
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-intake-binding:' || bot, 0));
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-pin:' || a.environment_id, 0));
  PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (s, a.goal_id) FOR SHARE;
  SELECT * INTO st FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, target_turn)
    AND (x.actor_id::text, x.principal_id::text) = (v2.setting('actor'), v2.setting('principal')) FOR UPDATE;
  IF NOT FOUND OR st.observation IS NULL OR author_body->>'observationDigest' IS DISTINCT FROM st.observation->>'digest'
      OR author_body->>'invocationId' IS DISTINCT FROM st.invocation_id
      OR NOT EXISTS (SELECT 1 FROM v2.usage_ledger l WHERE (l.scope_id, l.invocation_id, l.kind) = (s, st.invocation_id, 'settlement')) THEN
    RETURN false;
  END IF;
  IF v2.telegram_planning_fence(a, t.body#>>'{claim,grantSetDigest}') IS DISTINCT FROM 'live'
      OR v2.telegram_planning_direct_input_facts(a, 'synthesis') IS NULL THEN
    RAISE EXCEPTION 'claimed_planning_author_fenced' USING ERRCODE = '42501';
  END IF;
  IF st.author IS NOT NULL THEN RETURN st.author = author_body; END IF;
  UPDATE v2.telegram_planning_starts SET author = author_body WHERE (scope_id, turn_id) = (s, target_turn);
  RETURN true;
END $$;
ALTER FUNCTION v2.record_telegram_planning_author(text,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_author(text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_author(text,jsonb) TO v2_app;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
