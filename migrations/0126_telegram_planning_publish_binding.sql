-- TGP-P1b step 4 (#574, tgp1b-storage.md §4 row 2, tgp1b-step45-review.md decision 3): the publish binding of a claimed
-- attempt and the server-side publish gate.
-- * `bind_telegram_planning_publish`: the worker binds, once and before it submits, the exact `publish_plan` command
--   (command ID, canonical request hash) and the `expectedRevision` it will carry to its sealed handoff. The only write is
--   a narrow UPDATE of the three NULL binding columns; the same values again are a replay (also after the publish
--   committed, so a lost ACK resubmits the same command), any other values raise 23505.
--   Same locks, in the same order, as the handoff writer (0125), then the attempt fence. Two gates in the same
--   transaction before anything binds (tgp1b-i3a-decisions.md 5): every critique request the handoff sealed has an
--   attested verdict for exactly the sealed candidate (`critique_unattested`), and that candidate is the Goal's latest
--   critique draft (`critique_predecessor_required`). The definer reads both ledgers; the worker reads neither.
-- * `telegram_planning_publish_lock`: called by Commands before it locks the Goal head for any `publish_plan`. When the
--   target plan ID is a claimed attempt's plan, it takes the attempt's shared fence keys (recovery, manifest, intake
--   binding, pin), so the gate below reads a fence no installer write can move before commit.
-- * `telegram_planning_publish_gate`: called by Commands on the publish transaction, immediately before the plan is
--   inserted. It looks the attempt up by the plan ID alone, so a caller that omits the claim still meets it: no attempt
--   is 'none' (the generic path); otherwise the stored binding must equal the command exactly, the plan digest must be
--   the sealed candidate's, and the attempt fence (grants, expiry, revocation, manifest, membership, create cursor,
--   direct evidence origin, no intervening control, no plan yet) must be live for the calling worker.

GRANT CREATE ON SCHEMA v2 TO v2_policy;

GRANT UPDATE (command_id, command_hash, expected_revision) ON v2.telegram_planning_handoffs TO v2_policy;
CREATE POLICY telegram_planning_handoffs_publish_bind ON v2.telegram_planning_handoffs FOR UPDATE TO v2_policy
  USING (scope_id = v2.selected_scope() AND command_id IS NULL) WITH CHECK (scope_id = v2.selected_scope());
-- The publish gates read the attested critique ledger and the drafts of the selected scope only.
GRANT SELECT ON v2.plan_critique_entries, v2.plan_critique_drafts TO v2_policy;
CREATE POLICY plan_critique_entries_publish_gate ON v2.plan_critique_entries FOR SELECT TO v2_policy
  USING (scope_id = v2.selected_scope() AND attested);
CREATE POLICY plan_critique_drafts_publish_gate ON v2.plan_critique_drafts FOR SELECT TO v2_policy
  USING (scope_id = v2.selected_scope());

-- The shared fence keys of one attempt, in the established order (0119/0124/0125). Returns false (no lock) without one.
CREATE FUNCTION v2.telegram_planning_share_fence(a v2.telegram_planning_attempts) RETURNS boolean
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  bot text;
BEGIN
  IF a.attempt_id IS NULL THEN RETURN false; END IF;
  SELECT r.bot_id INTO bot FROM v2.telegram_intake_routes r WHERE r.route_id = a.route_id;
  IF bot IS NULL THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock_shared(171, 2);
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-manifest:' || a.environment_id || ':' || a.route_id, 0));
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-intake-binding:' || bot, 0));
  PERFORM pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-pin:' || a.environment_id, 0));
  RETURN true;
END $$;
REVOKE ALL ON FUNCTION v2.telegram_planning_share_fence(v2.telegram_planning_attempts) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_share_fence(v2.telegram_planning_attempts) TO v2_policy;

CREATE FUNCTION v2.bind_telegram_planning_publish(target_attempt text, target_plan text, target_grant text,
  target_set_digest text, cmd_id text, cmd_hash text, expected_rev bigint) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  a v2.telegram_planning_attempts;
  state text;
  head_revision bigint;
  saved v2.telegram_planning_handoffs;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN RETURN '"unclaimable"'::jsonb; END IF;
  a := v2.telegram_planning_own_attempt(target_attempt, target_plan, target_grant);
  IF NOT v2.telegram_planning_share_fence(a) THEN RETURN '"unclaimable"'::jsonb; END IF;
  SELECT h.revision INTO head_revision FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (s, a.goal_id) FOR SHARE;
  PERFORM pg_advisory_xact_lock(hashtextextended('["telegram_planning_handoffs",' || to_json(s)::text || ','
    || to_json(target_attempt)::text || ']', 0));
  -- The exact stored binding replays before the fence: after its publish committed (plan row, moved head) a publisher
  -- that lost the ACK binds the same values again, then resubmits the same command and reads the inbox receipt.
  -- A replay writes nothing; any other values still meet the fence and the checks below.
  SELECT * INTO saved FROM v2.telegram_planning_handoffs x WHERE (x.scope_id, x.attempt_id) = (s, target_attempt);
  IF FOUND AND saved.command_id IS NOT NULL
      AND (saved.command_id::text, saved.command_hash::text, saved.expected_revision::bigint) IS NOT DISTINCT FROM (cmd_id, cmd_hash, expected_rev) THEN
    RETURN jsonb_build_object('commandId', saved.command_id, 'expectedRevision', saved.expected_revision::bigint);
  END IF;
  state := v2.telegram_planning_fence(a, target_set_digest);
  IF state <> 'live' THEN RETURN to_jsonb(state); END IF;
  IF saved.attempt_id IS NULL THEN RETURN '"handoff_missing"'::jsonb; END IF;
  IF NOT COALESCE(cmd_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$', false) OR NOT COALESCE(cmd_hash ~ '^[0-9a-f]{64}$', false)
      OR expected_rev IS DISTINCT FROM head_revision OR expected_rev IS DISTINCT FROM saved.candidate_revision::bigint - 1 THEN
    RAISE EXCEPTION 'telegram_planning_publish_binding' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(saved.critique_requests) r WHERE NOT EXISTS (
      SELECT 1 FROM v2.plan_critique_entries e
      WHERE (e.scope_id, e.goal_id::text, e.plan_id::text, e.plan_digest::text) = (s, a.goal_id::text, a.plan_id::text, saved.candidate_digest::text)
        AND e.attested AND e.body->>'kind' = 'verdict' AND e.body->>'requestDigest' = r->>'requestDigest')) THEN
    RETURN '"critique_unattested"'::jsonb;
  END IF;
  IF (SELECT (d.plan_id::text, d.plan_digest::text) FROM v2.plan_critique_drafts d
      WHERE (d.scope_id, d.goal_id::text) = (s, a.goal_id::text) ORDER BY d.ordinal DESC LIMIT 1)
      IS DISTINCT FROM (a.plan_id::text, saved.candidate_digest::text) THEN
    RETURN '"critique_predecessor_required"'::jsonb;
  END IF;
  IF saved.command_id IS NOT NULL THEN
    IF (saved.command_id::text, saved.command_hash::text, saved.expected_revision::bigint) IS NOT DISTINCT FROM (cmd_id, cmd_hash, expected_rev) THEN
      RETURN jsonb_build_object('commandId', saved.command_id, 'expectedRevision', saved.expected_revision::bigint);
    END IF;
    RAISE EXCEPTION 'telegram_planning_publish_conflict' USING ERRCODE = '23505';
  END IF;
  UPDATE v2.telegram_planning_handoffs x SET command_id = cmd_id, command_hash = cmd_hash, expected_revision = expected_rev
    WHERE (x.scope_id, x.attempt_id) = (s, target_attempt) AND x.command_id IS NULL
    RETURNING * INTO saved;
  IF NOT FOUND THEN RAISE EXCEPTION 'telegram_planning_publish_conflict' USING ERRCODE = '23505'; END IF;
  RETURN jsonb_build_object('commandId', saved.command_id, 'expectedRevision', saved.expected_revision::bigint);
END $$;
ALTER FUNCTION v2.bind_telegram_planning_publish(text,text,text,text,text,text,bigint) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.bind_telegram_planning_publish(text,text,text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.bind_telegram_planning_publish(text,text,text,text,text,text,bigint) TO v2_app;

CREATE FUNCTION v2.telegram_planning_publish_lock(target_plan text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  a v2.telegram_planning_attempts;
BEGIN
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.plan_id) = (v2.selected_scope(), target_plan);
  IF NOT FOUND THEN RETURN false; END IF;
  -- A claimed plan whose route is gone still answers true: the gate refuses it.
  PERFORM v2.telegram_planning_share_fence(a);
  RETURN true;
END $$;
ALTER FUNCTION v2.telegram_planning_publish_lock(text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_publish_lock(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_publish_lock(text) TO v2_app;

CREATE FUNCTION v2.telegram_planning_publish_gate(target_plan text, cmd_id text, cmd_hash text, expected_rev bigint,
  plan_hash text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  s text := v2.selected_scope();
  a v2.telegram_planning_attempts;
  saved v2.telegram_planning_handoffs;
BEGIN
  SELECT * INTO a FROM v2.telegram_planning_attempts x WHERE (x.scope_id, x.plan_id) = (s, target_plan);
  IF NOT FOUND THEN RETURN 'none'; END IF;
  SELECT * INTO saved FROM v2.telegram_planning_handoffs x WHERE (x.scope_id, x.attempt_id) = (s, a.attempt_id);
  IF NOT FOUND OR saved.command_id IS NULL THEN RETURN 'publish_unbound'; END IF;
  IF (saved.command_id::text, saved.command_hash::text, saved.expected_revision::bigint, saved.candidate_digest::text)
      IS DISTINCT FROM (cmd_id, cmd_hash, expected_rev, plan_hash) THEN
    RETURN 'publish_binding_mismatch';
  END IF;
  RETURN coalesce(v2.telegram_planning_fence(a, v2.g5_canonical_digest(v2.telegram_planning_grant_pins(a))), 'unclaimable');
END $$;
ALTER FUNCTION v2.telegram_planning_publish_gate(text,text,text,bigint,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_planning_publish_gate(text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_planning_publish_gate(text,text,text,bigint,text) TO v2_app;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
