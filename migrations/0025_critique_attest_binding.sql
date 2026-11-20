-- A50-01: an Owner disposition is authorised only by a live approval grant for this exact plan.
-- Resource kind, resource, action, purpose, grantee and scope are fixed by the function, not taken from
-- the caller, and the entry must name the grant's exact revision and revoke epoch.
CREATE POLICY critique_attest_draft_read ON v2.plan_critique_drafts FOR SELECT TO v2_owner
  USING (v2.owned(scope_id, 'command'));

CREATE OR REPLACE FUNCTION v2.attest_plan_critique(row_scope text, target_goal text, target_plan text, target_digest text,
  target_entry text, entry jsonb, draft jsonb, draft_bytes text, owner_grant jsonb) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  kind text := entry->>'kind';
  expected text;
  saved jsonb;
  goal_owner record;
  expected_actor jsonb := jsonb_build_object('actorId', v2.setting('actor'), 'principalId', v2.setting('principal'));
  required_capability text;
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
    WHEN kind = 'verdict' AND jsonb_typeof(entry->'slot') = 'string' THEN entry->>'slot'
    WHEN kind = 'deferred' AND jsonb_typeof(entry->'slot') = 'string' AND jsonb_typeof(entry->'reason') = 'string' THEN 'deferred:' || (entry->>'slot') || ':' || (entry->>'reason')
    WHEN kind IN ('owner_debt', 'owner_fix') AND jsonb_typeof(entry->'findingId') = 'string' THEN 'owner-choice:' || (entry->>'findingId')
    WHEN kind IN ('verified', 'owner_verified', 'debt_confirmed') AND jsonb_typeof(entry->'findingId') = 'string' THEN 'closure:' || (entry->>'findingId')
  END;
  IF expected IS NULL OR expected IS DISTINCT FROM target_entry THEN
    RAISE EXCEPTION 'critique_attestation_binding_mismatch' USING ERRCODE = '22023';
  END IF;
  IF (kind = 'schedule') <> (draft IS NOT NULL AND draft_bytes IS NOT NULL) THEN
    RAISE EXCEPTION 'critique_attestation_binding_mismatch' USING ERRCODE = '22023';
  END IF;
  IF kind IN ('verified', 'debt_confirmed') AND entry->'actor' IS DISTINCT FROM expected_actor THEN
    RAISE EXCEPTION 'critique_attestation_binding_mismatch' USING ERRCODE = '22023';
  END IF;
  IF kind IN ('owner_verified', 'owner_debt', 'owner_fix') THEN
    IF v2.setting('role') IS DISTINCT FROM 'owner'
        OR goal_owner.owner_actor IS DISTINCT FROM v2.setting('actor')
        OR goal_owner.owner_id IS DISTINCT FROM v2.setting('principal')
        OR entry->'actor' IS DISTINCT FROM expected_actor
        OR owner_grant IS NULL
        OR owner_grant->>'actorId' IS DISTINCT FROM v2.setting('actor')
        OR owner_grant->>'principalId' IS DISTINCT FROM v2.setting('principal')
        OR jsonb_typeof(owner_grant->'grantId') IS DISTINCT FROM 'string'
        OR jsonb_typeof(owner_grant->'revision') IS DISTINCT FROM 'number'
        OR jsonb_typeof(owner_grant->'revokeEpoch') IS DISTINCT FROM 'number'
        OR entry->'authorization' IS DISTINCT FROM jsonb_build_object(
          'grantId', owner_grant->'grantId', 'revision', owner_grant->'revision', 'revokeEpoch', owner_grant->'revokeEpoch')
        OR owner_grant->>'scope' IS DISTINCT FROM row_scope THEN
      RAISE EXCEPTION 'current_owner_required' USING ERRCODE = '42501';
    END IF;
    SELECT body->>'approvalCapabilityId' INTO required_capability FROM v2.plan_critique_drafts
      WHERE (scope_id, goal_id, plan_id, plan_digest) = (row_scope, target_goal, target_plan, target_digest)
        AND jsonb_typeof(body->'approvalCapabilityId') = 'string';
    IF required_capability IS NULL OR required_capability = '' THEN
      RAISE EXCEPTION 'current_owner_required' USING ERRCODE = '42501';
    END IF;
    IF NOT COALESCE(v2.control_grant(row_scope, owner_grant->>'grantId', (owner_grant->>'revision')::bigint,
          (owner_grant->>'revokeEpoch')::bigint, v2.setting('actor'), v2.setting('principal'),
          'approval', target_plan, 'approve', 'command',
          required_capability, owner_grant->>'policyVersion', target_goal, target_plan, NULL), false) THEN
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
