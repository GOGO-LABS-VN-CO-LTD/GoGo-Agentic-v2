-- TGP-P1b commit 2a (#574, tgp1b-storage.md §3 commit 2, tgp1b-producer.md 2b.5): the handoff writer. The worker records
-- the sealed candidate of its attempt and the exact critique requests, once, after the planner turn's authorship was
-- sealed on a verified settlement. Replaces the superuser insert the commit-1 tests used.
-- * The candidate revision is the fenced create head's revision + 1, read here under the attempt fence, so the same
--   revision runs from assembly to publish (the claim receipt keeps its literal planRevision=1 for replay).
-- * The candidate names exactly the attempt's Goal and planned plan ID; its digest and bytes are the worker's (canonical
--   plan bytes are checked again before publish), bound here to the authored planner turn.
-- * Critique requests are 1..4 distinct request digests, each the exact object {requestDigest}; a critic slot prepares
--   only from one of them (0116).
-- A duplicate with the same bytes returns the stored row; any other bytes raise 23505. The publish binding columns stay
-- NULL here (written by publish).

GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE FUNCTION v2.record_telegram_planning_handoff(target_attempt text, target_plan text, target_grant text,
  target_set_digest text, candidate_rev bigint, candidate_hash text, candidate_body jsonb, requests jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  a v2.telegram_planning_attempts;
  state text;
  planner v2.telegram_planning_starts;
  planner_turn text := 'tgp-turn-' || v2.g5_canonical_digest(jsonb_build_array('tgp-turn-v1', target_attempt, 'synthesis'));
  head_revision bigint;
  saved v2.telegram_planning_handoffs;
BEGIN
  a := v2.telegram_planning_own_attempt(target_attempt, target_plan, target_grant);
  IF a.attempt_id IS NULL THEN RETURN '"unclaimable"'::jsonb; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('["telegram_planning_handoffs",' || to_json(s)::text || ','
    || to_json(target_attempt)::text || ']', 0));
  state := v2.telegram_planning_fence(a, target_set_digest);
  IF state <> 'live' THEN RETURN to_jsonb(state); END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.telegram_planning_snapshots x WHERE (x.scope_id, x.attempt_id) = (s, target_attempt)) THEN
    RETURN '"snapshot_missing"'::jsonb;
  END IF;
  -- The planner turn's start, its sealed observation and its authorship (written only after a verified, succeeded
  -- settlement on the pinned planner), all of this attempt's synthesis slot.
  SELECT * INTO planner FROM v2.telegram_planning_starts x WHERE (x.scope_id, x.turn_id) = (s, planner_turn);
  IF NOT FOUND OR planner.observation IS NULL OR planner.author IS NULL OR planner.reconciliation IS NOT NULL THEN
    RETURN '"planner_unauthored"'::jsonb;
  END IF;
  SELECT h.revision INTO head_revision FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (s, a.goal_id);
  IF head_revision IS NULL OR candidate_rev IS DISTINCT FROM head_revision + 1 OR candidate_rev < 2
      OR NOT COALESCE(candidate_hash ~ '^[0-9a-f]{64}$', false) OR jsonb_typeof(candidate_body) IS DISTINCT FROM 'object'
      OR candidate_body->>'revision' IS DISTINCT FROM candidate_rev::text
      OR candidate_body#>>'{path,goalId}' IS DISTINCT FROM a.goal_id::text
      OR candidate_body#>>'{path,planId}' IS DISTINCT FROM a.plan_id::text
      OR jsonb_typeof(requests) IS DISTINCT FROM 'array' OR jsonb_array_length(requests) NOT BETWEEN 1 AND 4
      OR EXISTS (SELECT 1 FROM jsonb_array_elements(requests) r
        WHERE r.value IS DISTINCT FROM jsonb_build_object('requestDigest', r.value->>'requestDigest')
          OR NOT COALESCE(r.value->>'requestDigest' ~ '^[0-9a-f]{64}$', false))
      OR (SELECT count(DISTINCT r.value->>'requestDigest') FROM jsonb_array_elements(requests) r) <> jsonb_array_length(requests) THEN
    RAISE EXCEPTION 'telegram_planning_handoff_binding' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO saved FROM v2.telegram_planning_handoffs x WHERE (x.scope_id, x.attempt_id) = (s, target_attempt);
  IF FOUND THEN
    IF (saved.candidate_revision::bigint, saved.planner_turn_id::text, saved.candidate_digest::text, saved.candidate, saved.critique_requests)
        IS NOT DISTINCT FROM (candidate_rev, planner_turn, candidate_hash, candidate_body, requests) THEN
      RETURN jsonb_build_object('candidateRevision', saved.candidate_revision::bigint, 'candidateDigest', saved.candidate_digest);
    END IF;
    RAISE EXCEPTION 'telegram_planning_handoff_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.telegram_planning_handoffs (scope_id, attempt_id, candidate_revision, planner_turn_id, candidate_digest, candidate,
      critique_requests, recorded_at)
    VALUES (s, target_attempt, candidate_rev, planner_turn, candidate_hash, candidate_body, requests,
      date_trunc('milliseconds', clock_timestamp()))
    RETURNING * INTO saved;
  RETURN jsonb_build_object('candidateRevision', saved.candidate_revision::bigint, 'candidateDigest', saved.candidate_digest);
END $$;
ALTER FUNCTION v2.record_telegram_planning_handoff(text,text,text,text,bigint,text,jsonb,jsonb) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_telegram_planning_handoff(text,text,text,text,bigint,text,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_telegram_planning_handoff(text,text,text,text,bigint,text,jsonb,jsonb) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
