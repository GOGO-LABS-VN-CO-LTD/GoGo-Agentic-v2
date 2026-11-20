-- G3P-R01: attested critique entries are written by one narrowly-privileged function inside the
-- authorising transaction, never by a second connection that can commit on its own.
CREATE FUNCTION v2.attest_plan_critique(row_scope text, target_goal text, target_plan text, target_digest text,
  target_entry text, entry jsonb, draft jsonb, draft_bytes text, owner_grant jsonb) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  kind text := entry->>'kind';
  expected text;
  saved jsonb;
  goal_owner record;
BEGIN
  IF NOT v2.owned(row_scope, 'command') THEN
    RAISE EXCEPTION 'critique_scope_unavailable' USING ERRCODE = '42501';
  END IF;
  SELECT owner_id, owner_actor INTO goal_owner FROM v2.goals WHERE scope_id = row_scope AND goal_id = target_goal;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'goal_unavailable' USING ERRCODE = '42501';
  END IF;
  expected := CASE
    WHEN kind = 'schedule' THEN 'schedule'
    WHEN kind = 'verdict' THEN entry->>'slot'
    WHEN kind = 'deferred' THEN 'deferred:' || (entry->>'slot') || ':' || (entry->>'reason')
    WHEN kind IN ('owner_debt', 'owner_fix') THEN 'owner-choice:' || (entry->>'findingId')
    WHEN kind IN ('verified', 'owner_verified', 'debt_confirmed') THEN 'closure:' || (entry->>'findingId')
  END;
  IF expected IS NULL OR expected IS DISTINCT FROM target_entry THEN
    RAISE EXCEPTION 'critique_attestation_binding_mismatch' USING ERRCODE = '22023';
  END IF;
  IF (kind = 'schedule') <> (draft IS NOT NULL AND draft_bytes IS NOT NULL) THEN
    RAISE EXCEPTION 'critique_attestation_binding_mismatch' USING ERRCODE = '22023';
  END IF;
  IF kind IN ('owner_verified', 'owner_debt', 'owner_fix') THEN
    IF v2.setting('role') IS DISTINCT FROM 'owner'
        OR goal_owner.owner_actor IS DISTINCT FROM v2.setting('actor')
        OR goal_owner.owner_id IS DISTINCT FROM v2.setting('principal')
        OR owner_grant IS NULL
        OR owner_grant->>'actorId' IS DISTINCT FROM v2.setting('actor')
        OR owner_grant->>'principalId' IS DISTINCT FROM v2.setting('principal')
        OR entry->'actor'->>'actorId' IS DISTINCT FROM v2.setting('actor')
        OR entry->'actor'->>'principalId' IS DISTINCT FROM v2.setting('principal')
        OR entry->'authorization'->>'grantId' IS DISTINCT FROM owner_grant->>'grantId'
        OR NOT COALESCE(v2.control_grant(owner_grant->>'scope', owner_grant->>'grantId', (owner_grant->>'revision')::bigint,
          (owner_grant->>'revokeEpoch')::bigint, owner_grant->>'actorId', owner_grant->>'principalId',
          owner_grant->>'resourceKind', owner_grant->>'resourceId', owner_grant->>'action', owner_grant->>'purpose',
          owner_grant->>'capabilityId', owner_grant->>'policyVersion', target_goal, target_plan, NULL), false) THEN
      RAISE EXCEPTION 'current_owner_required' USING ERRCODE = '42501';
    END IF;
  END IF;
  SELECT body INTO saved FROM v2.plan_critique_entries
    WHERE (scope_id, goal_id, plan_id, plan_digest, entry_id) = (row_scope, target_goal, target_plan, target_digest, target_entry)
      AND attested;
  IF FOUND THEN
    IF saved = entry THEN RETURN 'duplicate'; END IF;
    RAISE EXCEPTION 'critique_entry_conflict' USING ERRCODE = '23505';
  END IF;
  IF kind = 'schedule' THEN
    INSERT INTO v2.plan_critique_drafts (scope_id, goal_id, plan_id, plan_digest, body, canonical_bytes)
      VALUES (row_scope, target_goal, target_plan, target_digest, draft, draft_bytes);
  END IF;
  INSERT INTO v2.plan_critique_entries (scope_id, goal_id, plan_id, plan_digest, entry_id, body, attested)
    VALUES (row_scope, target_goal, target_plan, target_digest, target_entry, entry, true);
  RETURN 'inserted';
END
$$;
REVOKE ALL ON FUNCTION v2.attest_plan_critique(text,text,text,text,text,jsonb,jsonb,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.attest_plan_critique(text,text,text,text,text,jsonb,jsonb,text,jsonb) TO v2_provision;

-- The function owner is bound by FORCE ROW LEVEL SECURITY like every other role.
CREATE POLICY critique_attest_goal ON v2.goals FOR SELECT TO v2_owner USING (v2.owned(scope_id, 'command'));
CREATE POLICY critique_attest_read ON v2.plan_critique_entries FOR SELECT TO v2_owner USING (v2.owned(scope_id, 'command'));
CREATE POLICY critique_attest_insert ON v2.plan_critique_entries FOR INSERT TO v2_owner
  WITH CHECK (attested AND v2.owned(scope_id, 'command'));
CREATE POLICY critique_attest_draft_insert ON v2.plan_critique_drafts FOR INSERT TO v2_owner
  WITH CHECK (v2.owned(scope_id, 'command'));

-- Close the old path: the provisioning role can no longer write critique rows directly.
DROP POLICY critique_writer ON v2.plan_critique_entries;
DROP POLICY draft_writer ON v2.plan_critique_drafts;
REVOKE SELECT, INSERT ON v2.plan_critique_entries FROM v2_provision;
REVOKE SELECT, INSERT ON v2.plan_critique_drafts FROM v2_provision;
REVOKE USAGE ON SEQUENCE v2.plan_critique_drafts_ordinal_seq FROM v2_provision;
