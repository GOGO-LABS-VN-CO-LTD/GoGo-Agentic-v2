-- #246 B3: the verification leaf of DelegationEnvelopeV2 and its delegated consumer
-- (design dev/handoffs/agentic-v2/night/tgfull-design.md §2 rows "60 claim/export; 65 grants" and
-- "65 record-verification → 80 publish", §4 P4; Owner decision 2026-12-24 "verification leaf → B3, real verifier").
--
-- Envelope v2 pins an independent verifier (its own principal, custody and `qa-verify` key). The issuer service grants
-- it one direct `verify` leaf per live claim, reservation and epoch, under the same locks and replay rules as the
-- builder leaf (0102). The verifier signs each check at the prepared SHA; the isolated ingest login records it after
-- Node verified the Ed25519 signature against the presented SPKI and this entry compared that SPKI with the pin.
--
-- Publication stays gated by v2.g5_publish_verified. Its Owner-signed predicate is kept verbatim; the only change is
-- an alternative per receipt: a delegated receipt counts while its leaf is live (unretired, unexpired, current envelope,
-- kill epoch and generation), for the exact execution Run the leaf was issued to, signed with the verifier pin.
-- Nothing in v2.g5_verifier_grant_live, v2.record_g5_verification, v2.live_grant or v2.control_grant changes.
-- Deadlines read clock_timestamp(). No trigger is added on claims or leases.

-- The verification leaf is a second issuance kind next to builder-usage. The builder consumer still reads
-- builder-usage rows only (v2.delegated_usage_check filters by kind).
ALTER TABLE v2.delegation_issuances DROP CONSTRAINT delegation_issuances_kind_check;
ALTER TABLE v2.delegation_issuances ADD CONSTRAINT delegation_issuances_kind_check
  CHECK (kind IN ('builder-usage', 'verification'));

-- The v2 verifier role, re-checked in SQL after Node parsed the signed claims: three roles in order, a verifier with
-- the qa-verify purpose and its own principal and pin, an issuer allowed to grant it, and a TTL of at most 30 minutes.
CREATE FUNCTION v2.delegation_verifier_valid(claims jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE(jsonb_typeof(claims->'roles') = 'array' AND jsonb_array_length(claims->'roles') = 3
    AND claims#>>'{roles,0,role}' = 'builder' AND claims#>>'{roles,1,role}' = 'issuer'
    AND claims#>>'{roles,2,role}' = 'verifier'
    AND claims#>>'{roles,2,purpose}' = 'qa-verify'
    AND claims#>'{roles,2,operations}' = '["verification:record"]'::jsonb
    AND claims#>'{roles,1,operations}' = '["issue:builder-usage", "issue:verification"]'::jsonb
    AND claims#>>'{roles,2,subject,actorId}' NOT IN (claims#>>'{roles,0,subject,actorId}', claims#>>'{roles,1,subject,actorId}')
    AND claims#>>'{roles,2,subject,principalId}'
      NOT IN (claims#>>'{roles,0,subject,principalId}', claims#>>'{roles,1,subject,principalId}')
    AND claims#>>'{roles,2,keyDigest}'
      NOT IN (claims#>>'{roles,0,keyDigest}', claims#>>'{roles,1,keyDigest}', claims->>'ownerKeyDigest')
    AND jsonb_typeof(claims#>'{limits,verifierTtlMinutes}') = 'number'
    AND (claims#>>'{limits,verifierTtlMinutes}')::numeric BETWEEN 1 AND 30, false)
$$;
REVOKE ALL ON FUNCTION v2.delegation_verifier_valid(jsonb) FROM PUBLIC;

-- 0102's enrollment, now for version 1 (builder-only, unchanged) or version 2 (with the verifier).
CREATE OR REPLACE FUNCTION v2.enroll_delegation_envelope(signed_claims jsonb, proof_signature text, verified_key v2.digest) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_hash text := v2.g5_canonical_digest(signed_claims);
  v_revision bigint := (signed_claims->>'revision')::bigint;
  v_head v2.delegation_envelopes%ROWTYPE;
  v_existing v2.delegation_envelopes%ROWTYPE;
  v_has_head boolean;
  v_receipt jsonb;
BEGIN
  IF (session_user = 'g5_provision' AND pg_has_role(session_user, 'v2_provision', 'SET')
      AND signed_claims->>'action' = 'enroll-delegation'
      AND (signed_claims->>'version' = '1'
        OR (signed_claims->>'version' = '2' AND v2.delegation_verifier_valid(signed_claims)))
      AND proof_signature ~ '^[A-Za-z0-9_-]{85}[AQgw]$' AND signed_claims->>'ownerKeyDigest' = verified_key
      AND signed_claims#>>'{lifecycle,killGateRef}' = 'recovery-gate'
      AND EXISTS (SELECT 1 FROM v2.g5_owner_key_pin p WHERE p.singleton
        AND (p.environment_id, p.spki_digest) = (signed_claims->>'environmentId', verified_key))
      AND EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton
        AND (d.environment_id, d.policy_digest) = (signed_claims->>'environmentId', signed_claims->>'policyDigest'))
      AND (signed_claims->>'expiresAt')::timestamptz > clock_timestamp()) IS NOT TRUE THEN
    RAISE EXCEPTION 'delegation_enroll_denied' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  IF (signed_claims->>'expiresAt')::timestamptz <= clock_timestamp() THEN
    RAISE EXCEPTION 'delegation_enroll_denied' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_head FROM v2.delegation_envelopes e
    WHERE (e.environment_id, e.envelope_id) = (signed_claims->>'environmentId', signed_claims->>'envelopeId')
    ORDER BY e.revision DESC LIMIT 1 FOR UPDATE;
  v_has_head := FOUND;
  SELECT * INTO v_existing FROM v2.delegation_envelopes e WHERE e.digest = v_hash;
  IF FOUND THEN
    -- Ed25519 is deterministic: the replay of a committed enrollment carries the same signature.
    IF v_existing.signature = proof_signature AND v_existing.key_digest = verified_key THEN RETURN v_existing.receipt; END IF;
    RAISE EXCEPTION 'delegation_enroll_conflict' USING ERRCODE = '23505';
  END IF;
  IF (v_has_head AND (v_revision IS DISTINCT FROM v_head.revision + 1 OR signed_claims->>'previousDigest' IS DISTINCT FROM v_head.digest))
      OR (NOT v_has_head AND (v_revision IS DISTINCT FROM 1 OR signed_claims->>'previousDigest' IS NOT NULL)) THEN
    RAISE EXCEPTION 'delegation_enroll_conflict' USING ERRCODE = '23505';
  END IF;
  v_receipt := jsonb_build_object('version', 1, 'kind', 'delegation-enrollment', 'environmentId', signed_claims->'environmentId',
    'envelopeId', signed_claims->'envelopeId', 'revision', v_revision, 'digest', v_hash, 'previousDigest', signed_claims->'previousDigest',
    'revokeEpoch', COALESCE(v_head.revoke_epoch, 0), 'keyDigest', verified_key,
    'enrolledAt', v2.delegation_iso(clock_timestamp()));
  INSERT INTO v2.delegation_envelopes (environment_id, envelope_id, revision, digest, previous_digest, claims, signature,
    key_digest, scope_id, not_before, expires_at, horizon, revoke_epoch, receipt)
  VALUES (signed_claims->>'environmentId', signed_claims->>'envelopeId', v_revision, v_hash, signed_claims->>'previousDigest', signed_claims,
    proof_signature, verified_key, v2.json_scope(signed_claims#>'{target,scope}'), (signed_claims->>'notBefore')::timestamptz,
    (signed_claims->>'expiresAt')::timestamptz, (signed_claims#>>'{lifecycle,horizon}')::timestamptz, COALESCE(v_head.revoke_epoch, 0),
    v_receipt);
  -- A successor revision is a material change: leaves granted under older revisions stop now.
  IF v_has_head THEN PERFORM v2.delegation_retire(signed_claims->>'environmentId', signed_claims->>'envelopeId', 'superseded'); END IF;
  RETURN v_receipt;
END $$;
REVOKE ALL ON FUNCTION v2.enroll_delegation_envelope(jsonb, text, v2.digest) FROM PUBLIC;

-- 0102's definer reads, now also for the isolated ingest login in its execution binding: the delegated verification
-- entry re-reads the leaf's claim, lease, approval and Run through the same policies. Reads only; the claim lock
-- policy still names the attestor alone.
CREATE OR REPLACE FUNCTION v2.delegation_reads(target_scope text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT (session_user IN ('g5_delegation_attestor','g5_delegation_issuer')
      OR (pg_has_role(session_user, 'v2_app', 'MEMBER') AND v2.setting('purpose')='metering'
        AND v2.setting('role')='service' AND v2.setting('channel')='worker' AND v2.owned(target_scope,'finance'))
      OR (session_user = 'g5_check_ingest' AND v2.setting('purpose')='execution'
        AND v2.setting('role')='service' AND v2.setting('channel')='worker' AND v2.owned(target_scope,'dispatch')))
    AND EXISTS (SELECT 1 FROM v2.delegation_envelopes e
      WHERE e.scope_id = target_scope AND e.environment_id = v2.delegation_environment())
$$;
REVOKE ALL ON FUNCTION v2.delegation_reads(text) FROM PUBLIC;

-- 0102's delegation_issue_state, generalised by leaf kind. For 'builder-usage' the checks and the returned state are
-- exactly 0102's, except that a committed issuance is looked up by its own kind (the claim can now carry both).
-- 'verification' additionally needs a v2 envelope with a verifier, a leased claim with its execution Run, and the
-- verifier still an active service member for `verify`.
CREATE FUNCTION v2.delegation_leaf_state(request jsonb, lock_rows boolean, leaf_kind text) RETURNS jsonb
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_now timestamptz;
  v_env v2.delegation_envelopes%ROWTYPE;
  v_res v2.delegation_reservations%ROWTYPE;
  v_claim v2.scheduler_claims%ROWTYPE;
  v_lease v2.leases%ROWTYPE;
  v_task text := request->>'taskId';
  v_kill bigint;
  v_problem text;
  v_prior jsonb;
  v_existing_count bigint;
  v_existing_live boolean;
  v_claim_expiry timestamptz;
  v_head_epoch bigint;
  v_plan_body jsonb;
  v_target jsonb;
  v_limits jsonb;
  v_scope jsonb;
  v_builder jsonb;
  v_verifier jsonb;
  v_binding jsonb;
  v_binding_digest text;
BEGIN
  IF leaf_kind NOT IN ('builder-usage', 'verification') THEN
    RAISE EXCEPTION 'delegation_leaf_kind' USING ERRCODE = '42501';
  END IF;
  IF lock_rows THEN
    SELECT * INTO v_env FROM v2.delegation_envelopes e
      WHERE (e.environment_id, e.envelope_id) = (request->>'environmentId', request->>'envelopeId')
      ORDER BY e.revision DESC LIMIT 1 FOR UPDATE;
  ELSE
    SELECT * INTO v_env FROM v2.delegation_envelopes e
      WHERE (e.environment_id, e.envelope_id) = (request->>'environmentId', request->>'envelopeId')
      ORDER BY e.revision DESC LIMIT 1;
  END IF;
  IF NOT FOUND THEN RAISE EXCEPTION 'delegation_unavailable' USING ERRCODE = '42501'; END IF;
  IF lock_rows THEN
    SELECT * INTO v_res FROM v2.delegation_reservations r
      WHERE (r.environment_id, r.logical_run_id, r.window_purpose, r.generation)
        = (v_env.environment_id, request->>'logicalRunId', request->>'windowPurpose', (request->>'generation')::bigint)
      FOR UPDATE;
  ELSE
    SELECT * INTO v_res FROM v2.delegation_reservations r
      WHERE (r.environment_id, r.logical_run_id, r.window_purpose, r.generation)
        = (v_env.environment_id, request->>'logicalRunId', request->>'windowPurpose', (request->>'generation')::bigint);
  END IF;
  IF NOT FOUND OR v_res.envelope_id <> v_env.envelope_id OR v_res.scope_id IS DISTINCT FROM v2.json_scope(request#>'{goal,scope}')
      OR v_res.goal_id IS DISTINCT FROM request#>>'{goal,goalId}' THEN
    RAISE EXCEPTION 'delegation_reservation_missing' USING ERRCODE = '42501';
  END IF;
  -- The claim is resolved by its task, through the active-claim index; request ID and lease epoch are checked apart.
  IF lock_rows THEN
    PERFORM v2.delegation_lock_head(v_res.scope_id,v_res.goal_id);
    SELECT * INTO v_claim FROM v2.scheduler_claims c
      WHERE (c.scope_id, c.goal_id, c.plan_id, c.task_id) = (v_res.scope_id, v_res.goal_id, v_res.plan_id, v_task)
        AND c.disposition IN ('active', 'leased')
      FOR SHARE;
  ELSE
    SELECT * INTO v_claim FROM v2.scheduler_claims c
      WHERE (c.scope_id, c.goal_id, c.plan_id, c.task_id) = (v_res.scope_id, v_res.goal_id, v_res.plan_id, v_task)
        AND c.disposition IN ('active', 'leased');
  END IF;
  v_now := clock_timestamp();
  v_kill := v2.delegation_kill_epoch();
  SELECT i.receipt INTO v_prior FROM v2.delegation_issuances i
    WHERE (i.environment_id, i.logical_run_id, i.window_purpose, i.generation, i.task_id, i.claim_request_id, i.lease_epoch, i.kind)
      = (v_res.environment_id, v_res.logical_run_id, v_res.window_purpose, v_res.generation, v_task,
        request->>'claimRequestId', (request->>'leaseEpoch')::bigint, leaf_kind)
    LIMIT 1;
  SELECT count(*), bool_and(i.retired_at IS NULL AND i.expires_at > v_now) INTO v_existing_count, v_existing_live
    FROM v2.delegation_issuances i
    WHERE (i.environment_id, i.logical_run_id, i.window_purpose, i.generation, i.task_id, i.claim_request_id, i.lease_epoch, i.kind)
      = (v_res.environment_id, v_res.logical_run_id, v_res.window_purpose, v_res.generation, v_task,
        request->>'claimRequestId', (request->>'leaseEpoch')::bigint, leaf_kind);

  IF NOT v2.delegation_envelope_usable(v_env, v_now) THEN v_problem := 'delegation_unavailable';
  ELSIF leaf_kind = 'verification' AND (v_env.claims->>'version' IS DISTINCT FROM '2'
      OR NOT v2.delegation_verifier_valid(v_env.claims)) THEN
    v_problem := 'delegation_verification_unavailable';
  ELSIF v_res.envelope_digest <> v_env.digest OR v_res.revoke_epoch <> v_env.revoke_epoch OR v_res.kill_epoch <> v_kill
      OR v_res.generation <> v2.delegation_latest_generation(v_res.environment_id, v_res.logical_run_id, v_res.window_purpose) THEN
    v_problem := 'delegation_reservation_stale';
  ELSIF NOT EXISTS (SELECT 1 FROM v2.plan_tasks t WHERE (t.scope_id, t.goal_id, t.plan_id, t.task_id)
      = (v_res.scope_id, v_res.goal_id, v_res.plan_id, v_task)) THEN
    v_problem := 'delegation_task_unbound';
  ELSIF NOT EXISTS (SELECT 1 FROM v2.goal_heads h
      WHERE (h.scope_id,h.goal_id,h.plan_id)=(v_res.scope_id,v_res.goal_id,v_res.plan_id)
        AND h.admission_open AND NOT h.workflow_fenced) THEN
    v_problem := 'delegation_approval_stale';
  ELSIF v_claim.request_id IS NULL THEN
    v_problem := 'awaiting_claim';
  ELSIF v_claim.request_id IS DISTINCT FROM request->>'claimRequestId' THEN
    v_problem := 'delegation_claim_mismatch';
  ELSIF COALESCE(v_claim.lease_epoch, 0) IS DISTINCT FROM (request->>'leaseEpoch')::bigint THEN
    v_problem := 'delegation_claim_stale';
  ELSIF (v_claim.approval_id, v_claim.plan_digest) IS DISTINCT FROM (v_res.approval_id, v_res.plan_digest) THEN
    v_problem := 'delegation_claim_stale';
  END IF;
  IF v_problem IS NULL THEN
    SELECT h.scope_epoch, p.body INTO v_head_epoch, v_plan_body FROM v2.goal_heads h
      JOIN v2.plan_versions p ON (p.scope_id, p.goal_id, p.plan_id, p.digest) = (h.scope_id, h.goal_id, h.plan_id, v_res.plan_digest)
      WHERE (h.scope_id, h.goal_id, h.plan_id) = (v_res.scope_id, v_res.goal_id, v_res.plan_id)
        AND h.admission_open AND NOT h.workflow_fenced;
    v_target := v2.delegation_task_target(v_plan_body, v_task, v_env.claims#>>'{target,installationId}');
    IF v2.delegation_current_approval(v_res.scope_id, v_res.goal_id, v_res.plan_id, v_res.plan_digest)
          IS DISTINCT FROM v_res.approval_id::text OR v_head_epoch IS NULL THEN
      v_problem := 'delegation_approval_stale';
    ELSIF NOT v2.delegation_run_confirmed(v_res.scope_id, v_res.goal_id, v_res.approval_id, v_res.run_verdict) THEN
      v_problem := 'delegation_run_unconfirmed';
    ELSIF v_claim.scope_epoch IS DISTINCT FROM v_head_epoch OR v_plan_body->>'scopeEpoch' IS DISTINCT FROM v_head_epoch::text THEN
      v_problem := 'delegation_scope_epoch_stale';
    ELSIF v_target IS NULL THEN
      v_problem := 'delegation_target_unbound';
    ELSIF v_now >= v_res.window_ends_at THEN
      v_problem := 'delegation_window_closed';
    END IF;
  END IF;
  IF v_problem IS NULL THEN
    IF v_claim.lease_id IS NULL THEN
      -- A verification leaf names the execution Run, so it needs the leased claim.
      IF leaf_kind = 'verification' THEN v_problem := 'delegation_lease_inactive'; END IF;
      v_claim_expiry := v_claim.expires_at;
    ELSE
      SELECT * INTO v_lease FROM v2.leases l WHERE (l.scope_id, l.lease_id) = (v_claim.scope_id, v_claim.lease_id);
      -- A released or stop_unconfirmed lease, or another lease epoch, ends the claim's authority.
      IF v_lease.lease_id IS NULL OR v_lease.state IS DISTINCT FROM 'held' OR v_lease.epoch IS DISTINCT FROM v_claim.lease_epoch
          OR v_lease.scope_epoch IS DISTINCT FROM v_claim.scope_epoch
          OR (leaf_kind = 'verification' AND (v_claim.run_id IS NULL OR v_lease.run_id IS DISTINCT FROM v_claim.run_id)) THEN
        v_problem := 'delegation_lease_inactive';
      END IF;
      v_claim_expiry := v_lease.expires_at;
    END IF;
    IF v_problem IS NULL AND (v_claim_expiry IS NULL OR v_claim_expiry <= v_now) THEN
      v_problem := 'delegation_claim_expired';
    END IF;
  END IF;
  IF v_problem IS NULL THEN
    v_builder := v2.delegation_role(v_env.claims, 'builder')->'subject';
    v_verifier := v2.delegation_role(v_env.claims, 'verifier')->'subject';
    IF leaf_kind = 'builder-usage' AND NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE m.scope_id = v_res.scope_id AND m.active
          AND m.role = 'service' AND (m.actor_id, m.principal_id) = (v_builder->>'actorId', v_builder->>'principalId')
          AND 'metering' = ANY(m.purposes) AND 'finance' = ANY(m.privileges)) THEN
      v_problem := 'delegation_principal_inactive';
    ELSIF leaf_kind = 'verification' AND NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE m.scope_id = v_res.scope_id AND m.active
          AND m.role = 'service' AND (m.actor_id, m.principal_id) = (v_verifier->>'actorId', v_verifier->>'principalId')
          AND 'verify' = ANY(m.purposes)) THEN
      v_problem := 'delegation_principal_inactive';
    END IF;
  END IF;

  IF v_problem IS NOT NULL THEN
    IF v_prior IS NOT NULL THEN RETURN jsonb_build_object('status', 'historical', 'receipt', v_prior); END IF;
    IF v_problem = 'awaiting_claim' THEN RETURN jsonb_build_object('status', 'awaiting_claim', 'reservation', v_res.receipt); END IF;
    RAISE EXCEPTION '%', v_problem USING ERRCODE = '42501';
  END IF;
  IF v_existing_count > 0 THEN
    RETURN jsonb_build_object('status', CASE WHEN v_existing_live THEN 'issued' ELSE 'historical' END, 'receipt', v_prior);
  END IF;
  v_limits := v_env.claims->'limits';
  v_scope := v_env.claims#>'{target,scope}';
  -- The exact binding of the leaf (the same for both kinds). The issuer signs its digest; commit recomputes it under lock.
  v_binding := jsonb_build_object('version', 1, 'environmentId', v_env.environment_id, 'envelopeDigest', v_env.digest,
    'revokeEpoch', v_env.revoke_epoch, 'killEpoch', v_kill, 'logicalRunId', v_res.logical_run_id,
    'windowPurpose', v_res.window_purpose, 'generation', v_res.generation, 'reservationDigest', v_res.request_digest,
    'goal', v_res.receipt->'goal', 'planId', v_res.plan_id, 'planDigest', v_res.plan_digest,
    'approvalId', v_res.approval_id, 'taskId', v_task, 'repositoryId', v_target->'repositoryId',
    'baseRevision', v_target->'baseRevision', 'scopeEpoch', v_head_epoch,
    'claim', jsonb_build_object('requestId', v_claim.request_id, 'leaseId', v_claim.lease_id,
      'leaseEpoch', COALESCE(v_claim.lease_epoch, 0)));
  v_binding_digest := v2.g5_canonical_digest(v_binding);
  IF leaf_kind = 'verification' THEN
    RETURN jsonb_build_object('status', 'ready', 'kind', 'verification', 'binding', v_binding, 'bindingDigest', v_binding_digest,
      'executionRunId', v_claim.run_id,
      'leafIds', jsonb_build_object(
        'verifierGrantId', 'dlg-' || v2.g5_canonical_digest(jsonb_build_object('bindingDigest', v_binding_digest,
          'kind', 'verification', 'part', 'grant')),
        'verifierCapabilityId', 'g5-delegated-' || v2.g5_canonical_digest(jsonb_build_object('bindingDigest', v_binding_digest,
          'kind', 'verification', 'part', 'capability'))),
      'bounds', jsonb_build_object('now', v2.delegation_iso(v_now), 'envelopeExpiresAt', v2.delegation_iso(v_env.expires_at),
        'horizon', v2.delegation_iso(v_env.horizon), 'windowEndsAt', v2.delegation_iso(v_res.window_ends_at),
        'claimExpiresAt', v2.delegation_iso(v_claim_expiry),
        'verifierTtlMinutes', least((v_limits->>'verifierTtlMinutes')::int, 30)),
      'grantor', v2.delegation_role(v_env.claims, 'issuer')->'subject', 'verifier', v_verifier,
      'rolePolicyId', v_env.claims->'rolePolicyId', 'scope', v_scope,
      'verifierResource', jsonb_build_object('kind', 'task', 'scope', v_res.receipt#>'{goal,scope}', 'resourceId', v_task));
  END IF;
  RETURN jsonb_build_object('status', 'ready', 'binding', v_binding, 'bindingDigest', v_binding_digest,
    'leafIds', jsonb_build_object(
      'builderGrantId', 'dlg-' || v2.g5_canonical_digest(jsonb_build_object('bindingDigest', v_binding_digest,
        'kind', 'builder-usage', 'part', 'grant')),
      'builderCapabilityId', 'g5-delegated-' || v2.g5_canonical_digest(jsonb_build_object('bindingDigest', v_binding_digest,
        'kind', 'builder-usage', 'part', 'capability'))),
    'bounds', jsonb_build_object('now', v2.delegation_iso(v_now), 'envelopeExpiresAt', v2.delegation_iso(v_env.expires_at),
      'horizon', v2.delegation_iso(v_env.horizon), 'windowEndsAt', v2.delegation_iso(v_res.window_ends_at),
      'claimExpiresAt', v2.delegation_iso(v_claim_expiry),
      'builderTtlMinutes', v_limits->'builderTtlMinutes'),
    'grantor', v2.delegation_role(v_env.claims, 'issuer')->'subject', 'builder', v_builder,
    'rolePolicyId', v_env.claims->'rolePolicyId', 'scope', v_scope,
    'billingAccountId', v_limits->'billingAccountId', 'costCenterId', v_limits->'costCenterId',
    -- Same digest as builderUsageResource(path, billingAccountId, costCenterId) in src/execution/internal/builder-usage.ts.
    'builderResource', jsonb_build_object('kind', 'usage', 'scope', v_res.receipt#>'{goal,scope}', 'resourceId', v2.g5_canonical_digest(
      jsonb_build_object('path', v_res.receipt->'goal', 'billingAccountId', v_limits->'billingAccountId',
        'costCenterId', v_limits->'costCenterId'))));
END $$;
REVOKE ALL ON FUNCTION v2.delegation_leaf_state(jsonb, boolean, text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION v2.delegation_issue_state(request jsonb, lock_rows boolean) RETURNS jsonb
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  RETURN v2.delegation_leaf_state(request, lock_rows, 'builder-usage');
END $$;
REVOKE ALL ON FUNCTION v2.delegation_issue_state(jsonb, boolean) FROM PUBLIC;

CREATE FUNCTION v2.delegation_verification_context(request jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF session_user IS DISTINCT FROM 'g5_delegation_issuer' THEN
    RAISE EXCEPTION 'delegation_issuer_denied' USING ERRCODE = '42501';
  END IF;
  RETURN v2.delegation_leaf_state(request, false, 'verification');
END $$;
REVOKE ALL ON FUNCTION v2.delegation_verification_context(jsonb) FROM PUBLIC;

-- The verification leaf built by the issuer service matches the authoritative state field by field.
CREATE FUNCTION v2.delegation_verification_leaf_valid(body jsonb, state jsonb, bound timestamptz, at timestamptz)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE(jsonb_typeof(body) = 'object' AND jsonb_typeof(body->'capability') = 'object'
    AND (SELECT array_agg(k ORDER BY k COLLATE "C") FROM jsonb_object_keys(body) k) = ARRAY['capability', 'delegationAllowed',
      'expiresAt', 'grantId', 'grantee', 'granteeScope', 'grantor', 'issuedAt', 'kind', 'policyVersion', 'revision',
      'revokeEpoch', 'version']
    AND (SELECT array_agg(k ORDER BY k COLLATE "C") FROM jsonb_object_keys(body->'capability') k)
      = ARRAY['action', 'capabilityId', 'exportAllowed', 'purpose', 'resource', 'version']
    AND body->'version' = '1'::jsonb AND body->>'kind' = 'direct' AND body->'revision' = '1'::jsonb
    AND body->'revokeEpoch' = '0'::jsonb AND body->'delegationAllowed' = 'false'::jsonb
    AND body#>'{capability,version}' = '1'::jsonb AND body#>'{capability,exportAllowed}' = 'false'::jsonb
    AND body->'policyVersion' = state->'rolePolicyId' AND body->'grantor' = state->'grantor'
    AND body->'granteeScope' = state->'scope'
    AND body->'grantee' = state->'verifier'
    AND body#>'{capability,resource}' = state->'verifierResource'
    AND body#>>'{capability,action}' = 'verify'
    AND body#>>'{capability,purpose}' = 'verify'
    AND body->>'grantId' = state#>>'{leafIds,verifierGrantId}'
    AND body#>>'{capability,capabilityId}' = state#>>'{leafIds,verifierCapabilityId}'
    AND (body->>'issuedAt')::timestamptz <= at
    AND (body->>'issuedAt')::timestamptz >= at - interval '5 minutes'
    AND (body->>'expiresAt')::timestamptz > at
    AND (body->>'expiresAt')::timestamptz <= bound, false)
$$;
REVOKE ALL ON FUNCTION v2.delegation_verification_leaf_valid(jsonb, jsonb, timestamptz, timestamptz) FROM PUBLIC;

-- Same transaction rules as issue_delegated_leaves: recovery gate FOR UPDATE, then the envelope, reservation, head and
-- claim locks inside the state read; a replay returns the committed receipt; a retired or stale one is historical.
CREATE FUNCTION v2.issue_delegated_verification(request jsonb, binding_digest text, verifier_grant jsonb, proof jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_now timestamptz;
  v_state jsonb;
  v_env v2.delegation_envelopes%ROWTYPE;
  v_bound timestamptz;
  v_scope text;
  v_policy text;
  v_prepared text;
  v_receipt jsonb;
BEGIN
  IF session_user IS DISTINCT FROM 'g5_delegation_attestor' THEN
    RAISE EXCEPTION 'delegation_issuer_denied' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  v_state := v2.delegation_leaf_state(request, true, 'verification');
  IF v_state->>'status' IS DISTINCT FROM 'ready' THEN RETURN v_state; END IF;
  IF binding_digest IS DISTINCT FROM v_state->>'bindingDigest' THEN
    RAISE EXCEPTION 'delegation_binding_stale' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_env FROM v2.delegation_envelopes e
    WHERE (e.environment_id, e.digest) = (v_state#>>'{binding,environmentId}', v_state#>>'{binding,envelopeDigest}');
  IF NOT v2.delegation_proof_pinned(v_env.claims, proof) THEN
    RAISE EXCEPTION 'delegation_issuer_key' USING ERRCODE = '42501';
  END IF;
  v_now := clock_timestamp();
  v_bound := least(
    v_now + make_interval(mins => least((v_state#>>'{bounds,verifierTtlMinutes}')::int, 30)),
    (v_state#>>'{bounds,envelopeExpiresAt}')::timestamptz, (v_state#>>'{bounds,horizon}')::timestamptz,
    (v_state#>>'{bounds,windowEndsAt}')::timestamptz, (v_state#>>'{bounds,claimExpiresAt}')::timestamptz);
  IF NOT v2.delegation_verification_leaf_valid(verifier_grant, v_state, v_bound, v_now) THEN
    RAISE EXCEPTION 'delegation_leaf_binding' USING ERRCODE = '42501';
  END IF;
  v_prepared := v2.g5_canonical_digest(jsonb_build_object('action', 'issue-delegated-verification',
    'bindingDigest', binding_digest, 'executionRunId', v_state->'executionRunId', 'leaves', jsonb_build_array(verifier_grant)));
  v_scope := v2.json_scope(v_state->'scope');
  SELECT d.policy_digest INTO v_policy FROM v2.deployment d WHERE d.singleton;
  v_receipt := jsonb_build_object('version', 1, 'kind', 'delegation-verification-issuance', 'binding', v_state->'binding',
    'bindingDigest', binding_digest, 'preparedDigest', v_prepared, 'executionRunId', v_state->'executionRunId',
    'leaves', jsonb_build_array(jsonb_build_object('kind', 'verification', 'grant', verifier_grant)),
    'issuedAt', v2.delegation_iso(v_now));
  INSERT INTO v2.grant_epochs (scope_id, grant_id, revision, revoke_epoch, policy_version)
    VALUES (v_scope, verifier_grant->>'grantId', 1, 0, verifier_grant->>'policyVersion');
  INSERT INTO v2.grants (scope_id, grant_id, revision, revoke_epoch, policy_version,
    grantor_scope, grantor_actor, grantor_principal, grantee_scope, grantee_actor, grantee_principal,
    parent_id, parent_revision, parent_epoch, capability_id, resource_kind, resource_id,
    action, purpose, export_allowed, delegation_allowed, issued_at, expires_at, body, issued_policy_digest)
  VALUES (v_scope, verifier_grant->>'grantId', 1, 0, verifier_grant->>'policyVersion',
    v_scope, verifier_grant#>>'{grantor,actorId}', verifier_grant#>>'{grantor,principalId}',
    v_scope, verifier_grant#>>'{grantee,actorId}', verifier_grant#>>'{grantee,principalId}',
    NULL, NULL, NULL, verifier_grant#>>'{capability,capabilityId}', verifier_grant#>>'{capability,resource,kind}',
    verifier_grant#>>'{capability,resource,resourceId}', verifier_grant#>>'{capability,action}', verifier_grant#>>'{capability,purpose}',
    false, false, (verifier_grant->>'issuedAt')::timestamptz, (verifier_grant->>'expiresAt')::timestamptz, verifier_grant, v_policy);
  INSERT INTO v2.delegation_issuances (environment_id, logical_run_id, window_purpose, generation, task_id,
    claim_request_id, lease_epoch, kind, lease_id, scope_epoch, repository_id, base_revision, scope_id, goal_id, plan_id,
    envelope_id, envelope_digest, revoke_epoch, kill_epoch, binding_digest, prepared_digest, proof_spki,
    proof_signature, grant_id, expires_at, receipt)
  VALUES (v_state#>>'{binding,environmentId}', v_state#>>'{binding,logicalRunId}', v_state#>>'{binding,windowPurpose}',
    (v_state#>>'{binding,generation}')::bigint, v_state#>>'{binding,taskId}', v_state#>>'{binding,claim,requestId}',
    (v_state#>>'{binding,claim,leaseEpoch}')::bigint, 'verification', v_state#>>'{binding,claim,leaseId}',
    (v_state#>>'{binding,scopeEpoch}')::bigint, v_state#>>'{binding,repositoryId}', v_state#>>'{binding,baseRevision}',
    v_scope, v_state#>>'{binding,goal,goalId}', v_state#>>'{binding,planId}', v_env.envelope_id, v_env.digest,
    (v_state#>>'{binding,revokeEpoch}')::bigint, (v_state#>>'{binding,killEpoch}')::bigint, binding_digest, v_prepared,
    v2.delegation_spki(proof->>'spki'), proof->>'signature', verifier_grant->>'grantId',
    (verifier_grant->>'expiresAt')::timestamptz, v_receipt);
  RETURN jsonb_build_object('status', 'issued', 'receipt', v_receipt);
END $$;
REVOKE ALL ON FUNCTION v2.issue_delegated_verification(jsonb, text, jsonb, jsonb) FROM PUBLIC;

-- The facts behind the delegated branch of the publish guard, checked in order; NULL when the receipt counts, otherwise
-- the first failing fact (the ingest reports it in the error detail). Read-only.
CREATE FUNCTION v2.g5_delegated_verification_problem(target_scope text, target_goal v2.id, target_plan v2.id,
  target_task v2.id, target_run v2.id, check_body jsonb, signed_claims jsonb, key_digest v2.digest)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_now timestamptz := clock_timestamp();
  i v2.delegation_issuances%ROWTYPE;
  r v2.delegation_reservations%ROWTYPE;
  e v2.delegation_envelopes%ROWTYPE;
  c v2.scheduler_claims%ROWTYPE;
  l v2.leases%ROWTYPE;
  v_verifier jsonb;
BEGIN
  IF (CASE WHEN EXISTS (SELECT FROM pg_roles WHERE rolname = 'g5_check_ingest')
      THEN has_function_privilege('g5_check_ingest', 'v2.record_delegated_verification(jsonb,jsonb)', 'EXECUTE')
      ELSE false END) IS NOT TRUE THEN
    RETURN 'opt_in';
  END IF;
  IF (v2.owned(target_scope, 'dispatch') AND signed_claims->>'action' = 'record-delegated-verification'
      AND signed_claims->'check' = check_body AND check_body->>'result' = 'pass') IS NOT TRUE THEN
    RETURN 'binding';
  END IF;
  SELECT * INTO i FROM v2.delegation_issuances x
    WHERE (x.scope_id, x.grant_id, x.kind) = (target_scope, check_body#>>'{grant,grantId}', 'verification');
  IF NOT FOUND OR i.environment_id IS DISTINCT FROM v2.setting('environment')
      OR (i.goal_id, i.plan_id, i.task_id) IS DISTINCT FROM (target_goal, target_plan, target_task) THEN
    RETURN 'leaf_unknown';
  END IF;
  IF i.receipt->>'executionRunId' IS DISTINCT FROM target_run::text THEN RETURN 'leaf_run'; END IF;
  IF i.receipt#>'{leaves,0,grant}' IS DISTINCT FROM check_body->'grant' THEN RETURN 'leaf_grant'; END IF;
  IF i.retired_at IS NOT NULL OR i.expires_at <= v_now THEN RETURN 'leaf_inactive'; END IF;
  SELECT * INTO r FROM v2.delegation_reservations x
    WHERE (x.environment_id, x.logical_run_id, x.window_purpose, x.generation)
      = (i.environment_id, i.logical_run_id, i.window_purpose, i.generation);
  SELECT * INTO e FROM v2.delegation_envelopes x WHERE (x.environment_id, x.digest) = (i.environment_id, i.envelope_digest);
  IF r.logical_run_id IS NULL OR e.digest IS NULL THEN RETURN 'leaf_unbound'; END IF;
  IF i.kill_epoch IS DISTINCT FROM v2.delegation_kill_epoch() OR r.kill_epoch IS DISTINCT FROM i.kill_epoch
      OR r.generation IS DISTINCT FROM v2.delegation_latest_generation(r.environment_id, r.logical_run_id, r.window_purpose) THEN
    RETURN 'leaf_killed';
  END IF;
  IF e.revoke_epoch IS DISTINCT FROM i.revoke_epoch
      OR EXISTS (SELECT 1 FROM v2.delegation_envelopes newer
        WHERE (newer.environment_id, newer.envelope_id) = (e.environment_id, e.envelope_id) AND newer.revision > e.revision)
      OR NOT v2.delegation_envelope_usable(e, v_now) THEN
    RETURN 'envelope_unavailable';
  END IF;
  v_verifier := v2.delegation_role(e.claims, 'verifier');
  IF key_digest IS DISTINCT FROM v_verifier->>'keyDigest' THEN RETURN 'verifier_key'; END IF;
  IF check_body->'verifiedBy' IS DISTINCT FROM v_verifier->'subject'
      OR check_body#>'{grant,grantee}' IS DISTINCT FROM v_verifier->'subject'
      OR NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE m.scope_id = target_scope AND m.active AND m.role = 'service'
        AND (m.actor_id, m.principal_id) = (check_body#>>'{verifiedBy,actorId}', check_body#>>'{verifiedBy,principalId}')
        AND 'verify' = ANY(m.purposes)) THEN
    RETURN 'verifier_inactive';
  END IF;
  -- The leaf's claim is still current and its attempt is verified stopped (F-02/F-03).
  SELECT * INTO c FROM v2.scheduler_claims x
    WHERE (x.scope_id, x.goal_id, x.plan_id, x.task_id, x.request_id)
        = (i.scope_id, i.goal_id, i.plan_id, i.task_id, i.claim_request_id);
  IF c.request_id IS NULL OR c.disposition IS DISTINCT FROM 'leased'
      OR c.lease_id IS DISTINCT FROM i.lease_id OR c.lease_epoch IS DISTINCT FROM i.lease_epoch
      OR c.run_id IS DISTINCT FROM target_run OR c.scope_epoch IS DISTINCT FROM i.scope_epoch
      OR (c.approval_id, c.plan_digest) IS DISTINCT FROM (r.approval_id, r.plan_digest) THEN
    RETURN 'claim_stale';
  END IF;
  IF c.verified_stop_digest IS NULL THEN RETURN 'not_stopped'; END IF;
  SELECT * INTO l FROM v2.leases x WHERE (x.scope_id, x.lease_id) = (c.scope_id, c.lease_id);
  IF l.lease_id IS NULL OR l.epoch IS DISTINCT FROM c.lease_epoch OR l.run_id IS DISTINCT FROM c.run_id
      OR l.scope_epoch IS DISTINCT FROM c.scope_epoch OR l.state IS DISTINCT FROM 'released' OR NOT l.launch_started
      OR l.launch_intent IS DISTINCT FROM c.attempt_id THEN
    RETURN 'not_stopped';
  END IF;
  -- The claim's attempt prepared its publish delivery at exactly the checked SHA, under the same lease epoch.
  IF NOT EXISTS (SELECT 1 FROM v2.delivery_attempts d
      WHERE (d.scope_id, d.goal_id, d.plan_id, d.task_id, d.run_id, d.attempt_id)
          = (c.scope_id, c.goal_id, c.plan_id, c.task_id, c.run_id, c.attempt_id)
        AND (d.lease_id, d.lease_epoch) = (c.lease_id, c.lease_epoch)
        AND d.body->>'kind' = 'g5_publish' AND d.body->>'sha' = check_body->>'exactRevision') THEN
    RETURN 'not_prepared';
  END IF;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION v2.g5_delegated_verification_problem(text, v2.id, v2.id, v2.id, v2.id, jsonb, jsonb, v2.digest) FROM PUBLIC;

-- The delegated half of the publish guard, re-evaluated at every use (ingest and each guard call). A receipt counts
-- while its verification leaf is live, for exactly the execution Run the leaf was issued to, signed with the qa-verify
-- pin of the current envelope by the verifier it names, and while the leaf's claim is still the current one (same
-- request, lease and lease epoch, still leased), its lease released by the verified stop of the claim's own attempt, and
-- that attempt's publish delivery prepared at exactly the checked SHA. Owner-signed receipts never match. Where the
-- delegation opt-in never granted the B3 ingest entry it is false; EXECUTE stays with v2_app because the guard runs as
-- v2_app and PostgreSQL checks EXECUTE on every function of the expression even when the Owner branch decided.
CREATE FUNCTION v2.g5_delegated_verification_live(target_scope text, target_goal v2.id, target_plan v2.id,
  target_task v2.id, target_run v2.id, check_body jsonb, signed_claims jsonb, key_digest v2.digest)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT v2.g5_delegated_verification_problem(target_scope, target_goal, target_plan, target_task, target_run,
    check_body, signed_claims, key_digest) IS NULL
$$;
REVOKE ALL ON FUNCTION v2.g5_delegated_verification_live(text, v2.id, v2.id, v2.id, v2.id, jsonb, jsonb, v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.g5_delegated_verification_live(text, v2.id, v2.id, v2.id, v2.id, jsonb, jsonb, v2.digest) TO v2_app;

-- Only the isolated ingest login records a delegated check, in the same worker execution binding as the Owner-signed
-- entry. Node verified the Ed25519 signature over the claims' digest with the presented SPKI; here the SPKI must be the
-- qa-verify pin and the live predicate above must hold: the leaf's claim, lease epoch, reservation, kill and revoke
-- epochs are current, the claim's attempt is verified stopped, and its publish delivery was prepared at exactly the
-- checked SHA for the leaf's execution Run. Before prepare, or for any other SHA, nothing is recorded.
CREATE FUNCTION v2.record_delegated_verification(claims jsonb, proof jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  check_body jsonb := claims->'check';
  check_path jsonb := claims#>'{check,path}';
  target_scope text := v2.json_scope(claims#>'{check,path,scope}');
  receipt_grant_key text := (claims#>>'{check,grant,grantId}') || ':' ||
    (claims#>>'{check,grant,revision}') || ':' || (claims#>>'{check,grant,revokeEpoch}');
  v_issue v2.delegation_issuances%ROWTYPE;
  v_env v2.delegation_envelopes%ROWTYPE;
  v_pin text;
  v_problem text;
  v_signature_bytes bytea;
BEGIN
  IF (session_user = 'g5_check_ingest'
      AND v2.owned(target_scope, 'dispatch') AND v2.setting('purpose') = 'execution'
      AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker'
      AND claims->>'action' = 'record-delegated-verification' AND claims->>'environmentId' = v2.setting('environment')
      AND check_body->>'result' = 'pass'
      AND jsonb_typeof(proof) = 'object'
      AND (SELECT array_agg(k ORDER BY k COLLATE "C") FROM jsonb_object_keys(proof) k) = ARRAY['signature', 'spki']
      AND proof->>'signature' ~ '^[A-Za-z0-9_-]{85}[AQgw]$'
      AND v2.delegation_spki(proof->>'spki') IS NOT NULL
      AND v2.lock_open_gate(v2.setting('watermark'), v2.setting('head'))) IS NOT TRUE THEN
    RAISE EXCEPTION 'verification_authority_denied' USING ERRCODE = '42501';
  END IF;
  -- Serialize replay and conflict on the receipt key, as the Owner-signed entry does.
  PERFORM pg_advisory_xact_lock(hashtextextended(v2.g5_canonical_digest(jsonb_build_array(
    check_path, check_body->'verificationCheckId', check_body->'exactRevision', receipt_grant_key)), 443));
  SELECT * INTO v_issue FROM v2.delegation_issuances i
    WHERE (i.scope_id, i.grant_id, i.kind) = (target_scope, claims#>>'{check,grant,grantId}', 'verification');
  IF NOT FOUND THEN RAISE EXCEPTION 'grant_unavailable' USING ERRCODE = '42501'; END IF;
  SELECT * INTO v_env FROM v2.delegation_envelopes e
    WHERE (e.environment_id, e.digest) = (v_issue.environment_id, v_issue.envelope_digest);
  v_pin := v2.delegation_role(v_env.claims, 'verifier')->>'keyDigest';
  IF v_pin IS NULL OR encode(sha256(v2.delegation_spki(proof->>'spki')), 'hex') IS DISTINCT FROM v_pin THEN
    RAISE EXCEPTION 'verification_key_unpinned' USING ERRCODE = '42501';
  END IF;
  v_problem := v2.g5_delegated_verification_problem(target_scope, check_path->>'goalId', check_path->>'planId',
    check_path->>'taskId', check_path->>'executionRunId', check_body, claims, v_pin);
  IF v_problem IS NOT NULL THEN
    RAISE EXCEPTION 'grant_unavailable:delegated_%', v_problem USING ERRCODE = '42501';
  END IF;
  v_signature_bytes := decode(translate(proof->>'signature', '-_', '+/') || '==', 'base64');
  INSERT INTO v2.g5_verification_receipts
    (scope_id, goal_id, plan_id, task_id, run_id, check_id, exact_revision, body,
      signed_claims, signature, claims_digest, signature_digest, key_digest)
  VALUES (target_scope, check_path->>'goalId', check_path->>'planId', check_path->>'taskId', check_path->>'executionRunId',
    check_body->>'verificationCheckId', check_body->>'exactRevision', check_body,
    claims, proof->>'signature', v2.g5_canonical_digest(claims), encode(sha256(v_signature_bytes), 'hex'), v_pin)
  ON CONFLICT DO NOTHING;
  IF NOT FOUND AND NOT EXISTS (SELECT 1 FROM v2.g5_verification_receipts r
      WHERE (r.scope_id, r.goal_id, r.plan_id, r.task_id, r.run_id, r.check_id, r.exact_revision, r.grant_key) =
        (target_scope, check_path->>'goalId', check_path->>'planId', check_path->>'taskId', check_path->>'executionRunId',
         check_body->>'verificationCheckId', check_body->>'exactRevision', receipt_grant_key)
        AND (r.signed_claims, r.signature, r.key_digest) = (claims, proof->>'signature', v_pin)) THEN
    RAISE EXCEPTION 'verification_conflict' USING ERRCODE = '23505';
  END IF;
  RETURN jsonb_build_object('path', check_path, 'verificationCheckId', check_body->'verificationCheckId',
    'exactRevision', check_body->'exactRevision', 'keyDigest', v_pin);
END $$;
REVOKE ALL ON FUNCTION v2.record_delegated_verification(jsonb, jsonb) FROM PUBLIC;

-- The publisher guard (src/execution/internal/publisher.ts and write_g5_publish_effect call it unchanged). 0084's
-- statement is kept character for character; each receipt now passes through the Owner-signed check or the delegated one.
CREATE OR REPLACE FUNCTION v2.g5_publish_verified(target_scope text,target_goal v2.id,target_plan v2.id,
  target_task v2.id,target_run v2.id,approved_plan v2.digest,head_sha text)
RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.plan_versions p, LATERAL jsonb_array_elements(p.body->'tasks') task
    WHERE (p.scope_id,p.goal_id,p.plan_id,p.digest)=(target_scope,target_goal,target_plan,approved_plan)
      AND task#>>'{path,taskId}'=target_task AND jsonb_typeof(task->'dod')='array'
      AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(task->'dod') check_spec
        WHERE NOT EXISTS (SELECT 1 FROM v2.g5_verification_receipts r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.check_id,r.exact_revision)=
            (target_scope,target_goal,target_plan,target_task,target_run,check_spec->>'verificationCheckId',head_sha)
          AND r.signed_claims->>'environmentId'=v2.setting('environment') AND r.body->>'result'='pass'
          AND (v2.g5_verifier_grant_live(r.scope_id,r.task_id,r.body,v2.setting('environment'),v2.setting('policy'))
            OR v2.g5_delegated_verification_live(r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.body,r.signed_claims,r.key_digest)))));
$$;
REVOKE ALL ON FUNCTION v2.g5_publish_verified(text,v2.id,v2.id,v2.id,v2.id,v2.digest,text) FROM PUBLIC;

-- Commit, prepare and ingest entries reach only their own logins, and only where 0102's delegation opt-in granted the
-- attestor and issuer (deploy/g5/bootstrap.sql repeats this for an upgrade that opts in later).
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'g5_delegation_attestor') THEN
    IF has_function_privilege('g5_delegation_attestor', 'v2.issue_delegated_leaves(jsonb,text,jsonb,jsonb)', 'EXECUTE') THEN
      GRANT EXECUTE ON FUNCTION v2.issue_delegated_verification(jsonb,text,jsonb,jsonb) TO g5_delegation_attestor;
      IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'g5_check_ingest') THEN
        GRANT EXECUTE ON FUNCTION v2.record_delegated_verification(jsonb,jsonb) TO g5_check_ingest;
      END IF;
    END IF;
  END IF;
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'g5_delegation_issuer') THEN
    IF has_function_privilege('g5_delegation_issuer', 'v2.delegation_issue_context(jsonb)', 'EXECUTE') THEN
      GRANT EXECUTE ON FUNCTION v2.delegation_verification_context(jsonb) TO g5_delegation_issuer;
    END IF;
  END IF;
END $$;
