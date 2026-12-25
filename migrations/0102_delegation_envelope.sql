-- #246 B1a: Owner-signed delegation envelope, budget reservation and leaf issuance
-- (design dev/handoffs/agentic-v2/night/delegation-design.md §4–§5; Owner decisions 2026-12-24).
--
-- Only the proof attestor login g5_delegation_attestor reaches reserve/issue through these SECURITY DEFINER
-- entries. The signer login reads enrolled pins and prepares context. Node verifies the Owner's Ed25519 signature;
-- the commission login (g5_provision as v2_provision) attests an enrollment and the control login (g5_control as
-- v2_runtime_admin) a revoke. Every reservation and issuance also carries the issuer service's Ed25519 proof over
-- its exact binding, made with the key the active envelope pins. PostgreSQL has no Ed25519, so SQL checks that the
-- presented public key is the pinned one and stores the proof; the issuer client and the builder consumer verify
-- the signature itself before commit and again at consumption (src/persistence/delegation.ts).
--
-- A leaf is an ordinary direct grant row, so the policy gate keeps using v2.live_grant unchanged. Revoke and a
-- successor revision bump the leaf's v2.grant_epochs row. A claim, lease, approval, kill or window change is
-- enforced where the leaf is used: builder metering calls v2.delegated_usage_check with the real execution request
-- before the policy gate. No claim writer touches grant_epochs, so no broker transaction escalates its gate lock.
--
-- Lock order in every entry: recovery gate (SHARE for reserve, UPDATE for writers of grant rows), budget advisory
-- lock, envelope row, reservation row, claim row. The time used for a deadline is clock_timestamp() taken after
-- the last lock.

CREATE TABLE v2.delegation_envelopes (
  environment_id v2.id NOT NULL,
  envelope_id v2.id NOT NULL,
  revision v2.counter NOT NULL CHECK (revision > 0),
  digest v2.digest NOT NULL UNIQUE,
  previous_digest v2.digest,
  claims jsonb NOT NULL,
  signature text NOT NULL CHECK (signature ~ '^[A-Za-z0-9_-]{85}[AQgw]$'),
  key_digest v2.digest NOT NULL,
  scope_id text NOT NULL,
  not_before timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  horizon timestamptz NOT NULL,
  revoke_epoch v2.counter NOT NULL DEFAULT 0,
  revoked_at timestamptz,
  revoke_claims jsonb,
  revoke_signature text CHECK (revoke_signature ~ '^[A-Za-z0-9_-]{85}[AQgw]$'),
  revoke_receipt jsonb,
  receipt jsonb NOT NULL,
  PRIMARY KEY (environment_id, envelope_id, revision),
  CHECK ((revision = 1) = (previous_digest IS NULL)),
  CHECK (not_before < expires_at AND horizon <= expires_at),
  CHECK (num_nonnulls(revoked_at, revoke_claims, revoke_signature, revoke_receipt) IN (0, 4))
);

-- The deployment kill is the recovery gate (envelope killGateRef 'recovery-gate'). Each close moves this epoch;
-- a reservation or leaf made before the close never becomes usable again when the gate reopens.
CREATE TABLE v2.delegation_kill_fence (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  epoch v2.counter NOT NULL DEFAULT 0
);
INSERT INTO v2.delegation_kill_fence DEFAULT VALUES;

CREATE TABLE v2.delegation_reservations (
  environment_id v2.id NOT NULL,
  logical_run_id v2.id NOT NULL,
  window_purpose text NOT NULL CHECK (window_purpose = 'run'),
  generation v2.counter NOT NULL,
  envelope_id v2.id NOT NULL,
  envelope_revision v2.counter NOT NULL,
  envelope_digest v2.digest NOT NULL,
  authority_digest v2.digest NOT NULL,
  revoke_epoch v2.counter NOT NULL,
  kill_epoch v2.counter NOT NULL,
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  plan_digest v2.digest NOT NULL,
  approval_id v2.id NOT NULL,
  run_verdict text NOT NULL CHECK (run_verdict IN ('eligible', 'confirm_run')),
  window_id v2.id NOT NULL,
  account_id v2.id NOT NULL,
  input_digest v2.digest NOT NULL,
  request_digest v2.digest NOT NULL,
  proof_spki bytea NOT NULL,
  proof_signature text NOT NULL CHECK (proof_signature ~ '^[A-Za-z0-9_-]{85}[AQgw]$'),
  cap_amount v2.counter NOT NULL,
  calls v2.counter NOT NULL,
  g3_calls v2.counter NOT NULL DEFAULT 0,
  g3_micros v2.counter NOT NULL DEFAULT 0 CHECK (g3_micros <= cap_amount),
  cli_calls v2.counter NOT NULL DEFAULT 0,
  CHECK (g3_calls + cli_calls <= calls),
  window_starts_at timestamptz NOT NULL,
  window_ends_at timestamptz NOT NULL,
  receipt jsonb NOT NULL,
  -- The digest stays out of the key: a changed input is a conflict, never a second reservation.
  PRIMARY KEY (environment_id, logical_run_id, window_purpose, generation),
  FOREIGN KEY (environment_id, envelope_id, envelope_revision) REFERENCES v2.delegation_envelopes,
  FOREIGN KEY (scope_id, goal_id, plan_id, plan_digest) REFERENCES v2.plan_versions (scope_id, goal_id, plan_id, digest),
  FOREIGN KEY (scope_id, goal_id, approval_id) REFERENCES v2.approvals,
  FOREIGN KEY (scope_id, window_id) REFERENCES v2.budget_window_bindings (scope_id, window_id)
);
CREATE INDEX delegation_reservations_budget ON v2.delegation_reservations (environment_id, envelope_id, window_ends_at);
CREATE INDEX delegation_reservations_account ON v2.delegation_reservations (account_id, window_ends_at);

CREATE TABLE v2.delegation_issuances (
  environment_id v2.id NOT NULL,
  logical_run_id v2.id NOT NULL,
  window_purpose text NOT NULL,
  generation v2.counter NOT NULL,
  task_id v2.id NOT NULL,
  claim_request_id v2.id NOT NULL,
  lease_epoch v2.counter NOT NULL,
  kind text NOT NULL CHECK (kind = 'builder-usage'),
  lease_id v2.id,
  scope_epoch v2.counter NOT NULL,
  repository_id v2.id NOT NULL,
  base_revision v2.id NOT NULL,
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  envelope_id v2.id NOT NULL,
  envelope_digest v2.digest NOT NULL,
  revoke_epoch v2.counter NOT NULL,
  kill_epoch v2.counter NOT NULL,
  binding_digest v2.digest NOT NULL,
  prepared_digest v2.digest NOT NULL,
  proof_spki bytea NOT NULL,
  proof_signature text NOT NULL CHECK (proof_signature ~ '^[A-Za-z0-9_-]{85}[AQgw]$'),
  grant_id v2.id NOT NULL,
  expires_at timestamptz NOT NULL,
  retired_at timestamptz,
  retired_reason text CHECK (retired_reason IN ('revoked', 'superseded')),
  receipt jsonb NOT NULL,
  PRIMARY KEY (environment_id, logical_run_id, window_purpose, generation, task_id, claim_request_id, lease_epoch, kind),
  UNIQUE (scope_id, grant_id),
  CHECK ((retired_at IS NULL) = (retired_reason IS NULL)),
  FOREIGN KEY (environment_id, logical_run_id, window_purpose, generation) REFERENCES v2.delegation_reservations,
  FOREIGN KEY (scope_id, grant_id) REFERENCES v2.grant_epochs (scope_id, grant_id)
);
CREATE INDEX delegation_issuances_envelope ON v2.delegation_issuances (environment_id, envelope_id) WHERE retired_at IS NULL;

REVOKE ALL ON v2.delegation_envelopes, v2.delegation_reservations, v2.delegation_issuances, v2.delegation_kill_fence
  FROM PUBLIC;
ALTER TABLE v2.delegation_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.delegation_envelopes FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.delegation_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.delegation_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.delegation_issuances ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.delegation_issuances FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.delegation_kill_fence ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.delegation_kill_fence FORCE ROW LEVEL SECURITY;
CREATE POLICY delegation_definer ON v2.delegation_kill_fence TO v2_owner USING (true) WITH CHECK (true);

CREATE FUNCTION v2.delegation_environment() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT d.environment_id::text FROM v2.deployment d WHERE d.singleton
$$;
REVOKE ALL ON FUNCTION v2.delegation_environment() FROM PUBLIC;

CREATE FUNCTION v2.delegation_iso(value timestamptz) RETURNS text
LANGUAGE sql STABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT to_char(date_trunc('milliseconds', value) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
$$;
REVOKE ALL ON FUNCTION v2.delegation_iso(timestamptz) FROM PUBLIC;

CREATE FUNCTION v2.delegation_role(claims jsonb, role_name text) RETURNS jsonb
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT r FROM jsonb_array_elements(claims->'roles') r WHERE r->>'role' = role_name
$$;
REVOKE ALL ON FUNCTION v2.delegation_role(jsonb, text) FROM PUBLIC;

-- The signed authority a renewal must keep: everything except the revision chain and the envelope lifetime.
CREATE FUNCTION v2.delegation_authority(claims jsonb) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT v2.g5_canonical_digest(claims - 'revision' - 'previousDigest' - 'notBefore' - 'expiresAt')
$$;
REVOKE ALL ON FUNCTION v2.delegation_authority(jsonb) FROM PUBLIC;

-- SHA-256 of the DER SubjectPublicKeyInfo, the same digest as g5SpkiDigest. Base64url without padding in, hex out.
CREATE FUNCTION v2.delegation_spki(encoded text) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN encoded ~ '^[A-Za-z0-9_-]{40,200}$' THEN decode(rpad(translate(encoded, '-_', '+/'),
    ((length(encoded) + 3) / 4) * 4, '='), 'base64') END
$$;
REVOKE ALL ON FUNCTION v2.delegation_spki(text) FROM PUBLIC;

-- The issuer proof names the key the envelope pins for the issuer role.
CREATE FUNCTION v2.delegation_proof_pinned(claims jsonb, proof jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE(jsonb_typeof(proof) = 'object'
    AND (SELECT array_agg(k ORDER BY k COLLATE "C") FROM jsonb_object_keys(proof) k) = ARRAY['signature', 'spki']
    AND proof->>'signature' ~ '^[A-Za-z0-9_-]{85}[AQgw]$'
    AND encode(sha256(v2.delegation_spki(proof->>'spki')), 'hex') = v2.delegation_role(claims, 'issuer')->>'keyDigest',
    false)
$$;
REVOKE ALL ON FUNCTION v2.delegation_proof_pinned(jsonb, jsonb) FROM PUBLIC;

-- Definer reads require an enrolled target. Worker reads also require the selected metering scope and finance binding.
CREATE FUNCTION v2.delegation_reads(target_scope text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT (session_user IN ('g5_delegation_attestor','g5_delegation_issuer')
      OR (pg_has_role(session_user, 'v2_app', 'MEMBER') AND v2.setting('purpose')='metering'
        AND v2.setting('role')='service' AND v2.setting('channel')='worker' AND v2.owned(target_scope,'finance')))
    AND EXISTS (SELECT 1 FROM v2.delegation_envelopes e
      WHERE e.scope_id = target_scope AND e.environment_id = v2.delegation_environment())
$$;
REVOKE ALL ON FUNCTION v2.delegation_reads(text) FROM PUBLIC;

-- The definers (owned by v2_owner) see only this deployment's rows. The issuer login reads the same rows directly.
CREATE POLICY delegation_definer ON v2.delegation_envelopes TO v2_owner
  USING (environment_id = v2.delegation_environment()) WITH CHECK (environment_id = v2.delegation_environment());
CREATE POLICY delegation_definer ON v2.delegation_reservations TO v2_owner
  USING (environment_id = v2.delegation_environment()) WITH CHECK (environment_id = v2.delegation_environment());
CREATE POLICY delegation_definer ON v2.delegation_issuances TO v2_owner
  USING (environment_id = v2.delegation_environment()) WITH CHECK (environment_id = v2.delegation_environment());
CREATE POLICY delegation_issuer_read ON v2.delegation_envelopes FOR SELECT
  USING (session_user = 'g5_delegation_issuer' AND current_user = 'g5_delegation_issuer'
    AND environment_id = v2.delegation_environment());
CREATE POLICY delegation_issuer_read ON v2.delegation_reservations FOR SELECT
  USING (session_user = 'g5_delegation_issuer' AND current_user = 'g5_delegation_issuer'
    AND environment_id = v2.delegation_environment());
CREATE POLICY delegation_issuer_read ON v2.delegation_issuances FOR SELECT
  USING (session_user = 'g5_delegation_issuer' AND current_user = 'g5_delegation_issuer'
    AND environment_id = v2.delegation_environment());

CREATE POLICY delegation_issuer_goal ON v2.goals FOR SELECT TO v2_owner USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_head ON v2.goal_heads FOR SELECT TO v2_owner USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_plan ON v2.plan_versions FOR SELECT TO v2_owner USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_task ON v2.plan_tasks FOR SELECT TO v2_owner USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_approval ON v2.approvals FOR SELECT TO v2_owner USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_lease ON v2.leases FOR SELECT TO v2_owner USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_claim ON v2.scheduler_claims FOR SELECT TO v2_owner USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_run ON v2.owner_run_requirements FOR SELECT TO v2_owner
  USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_response ON v2.owner_review_responses FOR SELECT TO v2_owner
  USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_window ON v2.budget_window_bindings FOR SELECT TO v2_owner
  USING (v2.delegation_reads(scope_id));
CREATE POLICY delegation_issuer_reasoning ON v2.reasoning_windows FOR SELECT TO v2_owner
  USING (v2.delegation_reads(scope_id));
-- FOR SHARE on the claim makes a concurrent claim change wait for the leaf commit; no write.
CREATE POLICY delegation_issuer_claim_lock ON v2.scheduler_claims FOR UPDATE TO v2_owner
  USING (session_user = 'g5_delegation_attestor' AND v2.delegation_reads(scope_id)) WITH CHECK (false);
-- Serialize authority acquisition with a recovery head update. Reading a historical receipt takes no head lock.
CREATE POLICY delegation_head_lock ON v2.goal_heads FOR UPDATE TO v2_owner
  USING (v2.delegation_reads(scope_id)) WITH CHECK (false);
CREATE FUNCTION v2.delegation_lock_head(scope_key text, goal_key text) RETURNS void
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id)=(scope_key,goal_key) FOR SHARE;
END $$;
REVOKE ALL ON FUNCTION v2.delegation_lock_head(text,text) FROM PUBLIC;
CREATE POLICY delegation_owner_pin ON v2.g5_owner_key_pin FOR SELECT TO v2_owner
  USING (session_user IN ('g5_provision', 'g5_control'));

-- Authority moves forward only: an enrolled envelope changes once, from live to revoked with the next epoch.
CREATE FUNCTION v2.delegation_envelope_forward() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE' OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.revoke_epoch <> OLD.revoke_epoch + 1
      OR (NEW.environment_id, NEW.envelope_id, NEW.revision, NEW.digest, NEW.previous_digest, NEW.claims, NEW.signature,
        NEW.key_digest, NEW.scope_id, NEW.not_before, NEW.expires_at, NEW.horizon, NEW.receipt)
      IS DISTINCT FROM (OLD.environment_id, OLD.envelope_id, OLD.revision, OLD.digest, OLD.previous_digest, OLD.claims,
        OLD.signature, OLD.key_digest, OLD.scope_id, OLD.not_before, OLD.expires_at, OLD.horizon, OLD.receipt) THEN
    RAISE EXCEPTION 'delegation authority cannot go backwards' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION v2.delegation_envelope_forward() FROM PUBLIC;
CREATE TRIGGER delegation_envelope_forward BEFORE UPDATE OR DELETE ON v2.delegation_envelopes
  FOR EACH ROW EXECUTE FUNCTION v2.delegation_envelope_forward();

CREATE FUNCTION v2.delegation_no_delete() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  RAISE EXCEPTION 'delegation history is append-only' USING ERRCODE = '23514';
END $$;
REVOKE ALL ON FUNCTION v2.delegation_no_delete() FROM PUBLIC;
CREATE TRIGGER delegation_no_delete BEFORE DELETE ON v2.delegation_reservations
  FOR EACH ROW EXECUTE FUNCTION v2.delegation_no_delete();
CREATE TRIGGER delegation_no_delete BEFORE DELETE ON v2.delegation_issuances
  FOR EACH ROW EXECUTE FUNCTION v2.delegation_no_delete();

-- A gate close (recovery, restore, operator kill) moves the kill epoch in the closer's own transaction. It writes
-- only the fence row, which nothing else locks before the gate.
CREATE FUNCTION v2.delegation_gate_closed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  UPDATE v2.delegation_kill_fence SET epoch = epoch + 1 WHERE singleton;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION v2.delegation_gate_closed() FROM PUBLIC;
CREATE TRIGGER delegation_gate_closed AFTER UPDATE ON v2.recovery_gate
  FOR EACH ROW WHEN (OLD.is_open AND NOT NEW.is_open) EXECUTE FUNCTION v2.delegation_gate_closed();

CREATE FUNCTION v2.delegation_kill_epoch() RETURNS bigint
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT f.epoch FROM v2.delegation_kill_fence f WHERE f.singleton
$$;
REVOKE ALL ON FUNCTION v2.delegation_kill_epoch() FROM PUBLIC;

-- Retiring a leaf moves its epoch forward; the policy limits this to delegated leaves.
CREATE FUNCTION v2.delegation_leaf(target_scope text, target_grant text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.delegation_issuances i WHERE (i.scope_id, i.grant_id) = (target_scope, target_grant))
$$;
REVOKE ALL ON FUNCTION v2.delegation_leaf(text, text) FROM PUBLIC;
CREATE POLICY delegation_leaf_retire ON v2.grant_epochs FOR UPDATE TO v2_owner
  USING (v2.delegation_leaf(scope_id, grant_id)) WITH CHECK (v2.delegation_leaf(scope_id, grant_id));

-- Only revoke and a successor enrollment call this, both after taking the recovery gate FOR UPDATE first.
CREATE FUNCTION v2.delegation_retire(target_environment text, target_envelope text, reason text) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM v2.delegation_issuances i
      WHERE (i.environment_id, i.envelope_id) = (target_environment, target_envelope) AND i.retired_at IS NULL) THEN
    WITH retired AS (
      UPDATE v2.delegation_issuances i SET retired_at = clock_timestamp(), retired_reason = reason
      WHERE (i.environment_id, i.envelope_id) = (target_environment, target_envelope) AND i.retired_at IS NULL
      RETURNING i.scope_id, i.grant_id)
    UPDATE v2.grant_epochs e SET revoke_epoch = e.revoke_epoch + 1
      FROM retired r WHERE (e.scope_id, e.grant_id) = (r.scope_id, r.grant_id);
  END IF;
END $$;
REVOKE ALL ON FUNCTION v2.delegation_retire(text, text, text) FROM PUBLIC;

-- Live authority at a given instant: unrevoked, inside its signed lifetime and horizon, the deployment policy it
-- names, the recovery gate open, and the pinned issuer still an active service member. Unreadable = false.
CREATE FUNCTION v2.delegation_envelope_usable(e v2.delegation_envelopes, at timestamptz) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE(e.revoked_at IS NULL AND e.not_before <= at AND at < e.expires_at AND at < e.horizon
    AND EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton AND d.environment_id = e.environment_id
      AND d.policy_digest = e.claims->>'policyDigest')
    AND (SELECT g.is_open AND NOT g.restore_required FROM v2.recovery_gate g WHERE g.singleton)
    AND EXISTS (SELECT 1 FROM v2.memberships m WHERE m.scope_id = e.scope_id AND m.active AND m.role = 'service'
      AND (m.actor_id, m.principal_id) = (v2.delegation_role(e.claims, 'issuer')#>>'{subject,actorId}',
        v2.delegation_role(e.claims, 'issuer')#>>'{subject,principalId}')), false)
$$;
REVOKE ALL ON FUNCTION v2.delegation_envelope_usable(v2.delegation_envelopes, timestamptz) FROM PUBLIC;

-- The current whole-plan decision for the Goal must approve exactly this plan revision.
CREATE FUNCTION v2.delegation_current_approval(target_scope text, target_goal text, target_plan text, target_digest text)
RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT latest.approval_id::text FROM (SELECT a.approval_id, a.plan_id, a.plan_digest, a.body FROM v2.approvals a
    WHERE (a.scope_id, a.goal_id) = (target_scope, target_goal) AND a.task_id IS NULL
    ORDER BY a.decision_sequence DESC LIMIT 1) latest
  WHERE (latest.plan_id, latest.plan_digest) = (target_plan, target_digest) AND latest.body->>'decision' = 'approve'
$$;
REVOKE ALL ON FUNCTION v2.delegation_current_approval(text, text, text, text) FROM PUBLIC;

-- Conditional Run confirmation, the persisted half of runConfirmation (src/persistence/commands.ts:487): when the
-- decision recorded a Run requirement or the trusted policy returned confirm_run, the Owner's Run response must exist.
CREATE FUNCTION v2.delegation_run_confirmed(target_scope text, target_goal text, target_approval text, verdict text)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE(verdict IN ('eligible', 'confirm_run') AND (
    NOT (verdict = 'confirm_run'
      OR EXISTS (SELECT 1 FROM v2.owner_run_requirements r
        WHERE (r.scope_id, r.goal_id, r.approval_id) = (target_scope, target_goal, target_approval))
      OR EXISTS (SELECT 1 FROM v2.owner_review_responses o WHERE (o.scope_id, o.goal_id) = (target_scope, target_goal)
        AND o.body->>'approvalId' = target_approval AND o.body->>'runRequired' = 'true'))
    OR EXISTS (SELECT 1 FROM v2.owner_review_responses o WHERE (o.scope_id, o.goal_id) = (target_scope, target_goal)
      AND o.body->>'approvalId' = target_approval AND o.body->>'kind' = 'run')), false)
$$;
REVOKE ALL ON FUNCTION v2.delegation_run_confirmed(text, text, text, text) FROM PUBLIC;

-- The approved task's repository and base: the task names both, and the plan binds that repository to the
-- envelope's installation. A task body without them, or for another installation, has no binding.
CREATE FUNCTION v2.delegation_task_target(plan_body jsonb, target_task text, installation text) RETURNS jsonb
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object('repositoryId', t->>'repositoryId', 'baseRevision', t->>'baseRevision')
  FROM jsonb_array_elements(CASE WHEN jsonb_typeof(plan_body->'tasks') = 'array' THEN plan_body->'tasks' END) t
  WHERE t#>>'{path,taskId}' = target_task AND jsonb_typeof(t->'repositoryId') = 'string'
    AND jsonb_typeof(t->'baseRevision') = 'string' AND length(t->>'baseRevision') > 0
    AND EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(plan_body#>'{planning,repositories}') = 'array'
        THEN plan_body#>'{planning,repositories}' END) r
      WHERE r->>'repositoryId' = t->>'repositoryId' AND r->>'installationId' = installation)
  LIMIT 1
$$;
REVOKE ALL ON FUNCTION v2.delegation_task_target(jsonb, text, text) FROM PUBLIC;

CREATE FUNCTION v2.enroll_delegation_envelope(signed_claims jsonb, proof_signature text, verified_key v2.digest) RETURNS jsonb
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
      AND signed_claims->>'action' = 'enroll-delegation' AND signed_claims->>'version' = '1'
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
GRANT EXECUTE ON FUNCTION v2.enroll_delegation_envelope(jsonb, text, v2.digest) TO v2_provision;

CREATE FUNCTION v2.revoke_delegation_envelope(signed_claims jsonb, proof_signature text, verified_key v2.digest) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_head v2.delegation_envelopes%ROWTYPE;
  v_receipt jsonb;
BEGIN
  IF (session_user = 'g5_control' AND pg_has_role(session_user, 'v2_runtime_admin', 'SET')
      AND signed_claims->>'action' = 'revoke-delegation' AND signed_claims->>'version' = '1'
      AND proof_signature ~ '^[A-Za-z0-9_-]{85}[AQgw]$'
      AND EXISTS (SELECT 1 FROM v2.g5_owner_key_pin p WHERE p.singleton
        AND (p.environment_id, p.spki_digest) = (signed_claims->>'environmentId', verified_key))
      AND signed_claims->>'environmentId' = v2.delegation_environment()
      AND (signed_claims->>'issuedAt')::timestamptz <= clock_timestamp()
      AND (signed_claims->>'expiresAt')::timestamptz > clock_timestamp()
      AND (signed_claims->>'expiresAt')::timestamptz - (signed_claims->>'issuedAt')::timestamptz <= interval '5 minutes') IS NOT TRUE THEN
    RAISE EXCEPTION 'delegation_revoke_denied' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  -- The same row lock the issuer takes: a revoke and a leaf commit never interleave.
  SELECT * INTO v_head FROM v2.delegation_envelopes e
    WHERE (e.environment_id, e.envelope_id) = (signed_claims->>'environmentId', signed_claims->>'envelopeId')
    ORDER BY e.revision DESC LIMIT 1 FOR UPDATE;
  IF FOUND AND v_head.revoke_claims = signed_claims AND v_head.revoke_signature = proof_signature THEN
    RETURN v_head.revoke_receipt;
  END IF;
  IF NOT FOUND OR v_head.revoked_at IS NOT NULL OR v_head.digest IS DISTINCT FROM signed_claims->>'activeDigest'
      OR v_head.revoke_epoch IS DISTINCT FROM (signed_claims->>'expectedEpoch')::bigint THEN
    RAISE EXCEPTION 'delegation_revoke_conflict' USING ERRCODE = '23505';
  END IF;
  v_receipt := jsonb_build_object('version', 1, 'kind', 'delegation-revocation', 'environmentId', v_head.environment_id,
    'envelopeId', v_head.envelope_id, 'revision', v_head.revision, 'digest', v_head.digest,
    'revokeEpoch', v_head.revoke_epoch + 1, 'commandId', signed_claims->'commandId', 'keyDigest', verified_key,
    'revokedAt', v2.delegation_iso(clock_timestamp()));
  UPDATE v2.delegation_envelopes e SET revoked_at = clock_timestamp(), revoke_epoch = e.revoke_epoch + 1,
    revoke_claims = signed_claims, revoke_signature = proof_signature, revoke_receipt = v_receipt
    WHERE (e.environment_id, e.envelope_id, e.revision) = (v_head.environment_id, v_head.envelope_id, v_head.revision);
  PERFORM v2.delegation_retire(v_head.environment_id, v_head.envelope_id, 'revoked');
  RETURN v_receipt;
END $$;
REVOKE ALL ON FUNCTION v2.revoke_delegation_envelope(jsonb, text, v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.revoke_delegation_envelope(jsonb, text, v2.digest) TO v2_runtime_admin;

-- The latest reservation of a Run lineage. Older generations are superseded and grant nothing.
CREATE FUNCTION v2.delegation_latest_generation(target_environment text, target_run text, target_purpose text)
RETURNS bigint LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT max(r.generation) FROM v2.delegation_reservations r
  WHERE (r.environment_id, r.logical_run_id, r.window_purpose) = (target_environment, target_run, target_purpose)
$$;
REVOKE ALL ON FUNCTION v2.delegation_latest_generation(text, text, text) FROM PUBLIC;

-- Remaining holds and committed charges are disjoint. A successful G3 booking converts part of
-- its own generation's hold to a G3 ledger charge. A CLI reservation converts exactly one call.
CREATE FUNCTION v2.delegation_live_holds(at_time timestamptz) RETURNS SETOF v2.delegation_reservations
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT r.* FROM v2.delegation_reservations r
  WHERE r.window_ends_at > at_time AND r.kill_epoch = v2.delegation_kill_epoch()
    AND r.generation = v2.delegation_latest_generation(r.environment_id,r.logical_run_id,r.window_purpose)
    AND EXISTS (SELECT 1 FROM v2.delegation_envelopes e WHERE e.digest=r.envelope_digest AND e.revoked_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM v2.delegation_envelopes newer
        WHERE (newer.environment_id,newer.envelope_id)=(e.environment_id,e.envelope_id) AND newer.revision>e.revision))
$$;
REVOKE ALL ON FUNCTION v2.delegation_live_holds(timestamptz) FROM PUBLIC;

-- Count each Run's authoritative G3 charges once, even after its hold expires or renews.
CREATE FUNCTION v2.delegation_envelope_usage(env text, envelope text, account text, scope_key text, goal text,
    replacing_run text, at_time timestamptz) RETURNS numeric
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
  SELECT (SELECT coalesce(sum(m.run_micros),0)
    FROM (SELECT r.account_id,r.scope_id,r.goal_id FROM v2.delegation_reservations r
      WHERE (r.environment_id,r.envelope_id)=(env,envelope)
      UNION SELECT account,scope_key,goal) lineage
    CROSS JOIN LATERAL v2.g3_budget_usage(lineage.account_id,lineage.scope_id,lineage.goal_id) m)
    + (SELECT coalesce(sum(r.cap_amount-r.g3_micros),0) FROM v2.delegation_live_holds(at_time) r
      WHERE (r.environment_id,r.envelope_id)=(env,envelope) AND r.logical_run_id IS DISTINCT FROM replacing_run)
$$;
REVOKE ALL ON FUNCTION v2.delegation_envelope_usage(text,text,text,text,text,text,timestamptz) FROM PUBLIC;

CREATE FUNCTION v2.reserve_delegation(request jsonb, proof jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_now timestamptz;
  v_env v2.delegation_envelopes%ROWTYPE;
  v_prior v2.delegation_reservations%ROWTYPE;
  v_previous v2.delegation_reservations%ROWTYPE;
  v_binding v2.budget_window_bindings%ROWTYPE;
  v_window v2.reasoning_windows%ROWTYPE;
  v_account v2.budget_accounts%ROWTYPE;
  v_scope text := v2.json_scope(request#>'{goal,scope}');
  v_goal text := request#>>'{goal,goalId}';
  v_run text := request->>'logicalRunId';
  v_purpose text := request->>'windowPurpose';
  v_verdict text := request->>'executionVerdict';
  v_generation bigint := (request->>'generation')::bigint;
  v_request_digest text := v2.g5_canonical_digest(jsonb_build_object('action', 'reserve-delegation', 'request', request));
  v_limits jsonb;
  v_plan text;
  v_plan_digest text;
  v_plan_body jsonb;
  v_workflow text;
  v_head_epoch bigint;
  v_approval text;
  v_authority text;
  v_input_digest text;
  v_kill bigint;
  v_window_calls bigint;
  v_account_calls bigint;
  v_account_micros numeric;
  v_run_calls bigint;
  v_run_micros numeric;
  v_reserved_micros numeric;
  v_reserved_calls numeric;
  v_amount bigint;
  v_calls bigint;
  v_ends timestamptz;
  v_receipt jsonb;
BEGIN
  IF session_user IS DISTINCT FROM 'g5_delegation_attestor' THEN
    RAISE EXCEPTION 'delegation_issuer_denied' USING ERRCODE = '42501';
  END IF;
  -- Kill fence: a gate close either waits for this reservation (and then moves the kill epoch past it) or is seen.
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR SHARE;
  SELECT * INTO v_env FROM v2.delegation_envelopes e
    WHERE (e.environment_id, e.envelope_id) = (request->>'environmentId', request->>'envelopeId')
    ORDER BY e.revision DESC LIMIT 1;
  IF NOT FOUND THEN RAISE EXCEPTION 'delegation_unavailable' USING ERRCODE = '42501'; END IF;
  IF v_scope IS DISTINCT FROM v_env.scope_id OR v_purpose IS DISTINCT FROM 'run' OR v_generation IS NULL OR v_generation < 0 THEN
    RAISE EXCEPTION 'delegation_scope_denied' USING ERRCODE = '42501';
  END IF;
  v_limits := v_env.claims->'limits';
  -- The pinned window: the Run's current budget binding, for the envelope's billing account and cost center.
  SELECT b.* INTO v_binding FROM v2.budget_window_bindings b
    WHERE (b.scope_id, b.goal_id, b.lane, b.logical_run_id) = (v_scope, v_goal, 'g3', v_run)
    ORDER BY b.generation DESC LIMIT 1;
  IF NOT FOUND THEN RAISE EXCEPTION 'delegation_window_unbound' USING ERRCODE = '42501'; END IF;
  IF (v_binding.account_id, v_binding.cost_center_id) IS DISTINCT FROM (v_limits->>'billingAccountId', v_limits->>'costCenterId')
      OR v_limits->>'capUnit' IS DISTINCT FROM 'usd_micros' THEN
    RAISE EXCEPTION 'delegation_billing_mismatch' USING ERRCODE = '42501';
  END IF;
  PERFORM v2.delegation_lock_head(v_scope,v_goal);
  PERFORM v2.lock_budget(v_binding.account_id, v_scope, v_goal);
  IF v_binding IS DISTINCT FROM (SELECT b FROM v2.budget_window_bindings b
      WHERE (b.scope_id,b.goal_id,b.lane,b.logical_run_id)=(v_scope,v_goal,'g3',v_run)
      ORDER BY b.generation DESC LIMIT 1) THEN
    RAISE EXCEPTION 'delegation_window_unbound' USING ERRCODE='42501';
  END IF;
  SELECT * INTO v_env FROM v2.delegation_envelopes e
    WHERE (e.environment_id, e.envelope_id) = (request->>'environmentId', request->>'envelopeId')
    ORDER BY e.revision DESC LIMIT 1 FOR UPDATE;
  v_now := clock_timestamp();
  v_kill := v2.delegation_kill_epoch();
  IF NOT v2.delegation_envelope_usable(v_env, v_now) THEN
    RAISE EXCEPTION 'delegation_unavailable' USING ERRCODE = '42501';
  END IF;
  IF NOT v2.delegation_proof_pinned(v_env.claims, proof) THEN
    RAISE EXCEPTION 'delegation_issuer_key' USING ERRCODE = '42501';
  END IF;
  v_limits := v_env.claims->'limits';
  SELECT h.plan_id, h.workflow_key, h.scope_epoch, p.digest, p.body
    INTO v_plan, v_workflow, v_head_epoch, v_plan_digest, v_plan_body FROM v2.goals g
    JOIN v2.goal_heads h ON (h.scope_id, h.goal_id) = (g.scope_id, g.goal_id)
    JOIN v2.plan_versions p ON (p.scope_id, p.goal_id, p.plan_id) = (h.scope_id, h.goal_id, h.plan_id)
    WHERE (g.scope_id, g.goal_id) = (v_scope, v_goal) AND g.body->>'environmentId' = v_env.environment_id
      AND NOT h.workflow_fenced AND (h.workflow_phase IS DISTINCT FROM 'executing' OR h.admission_open);
  -- The Run identity is the Goal's workflow, the same ID ingress reports as logicalRunId.
  IF v_workflow IS NULL OR v_run IS DISTINCT FROM 'goal-' || v_workflow THEN
    RAISE EXCEPTION 'delegation_run_unbound' USING ERRCODE = '42501';
  END IF;
  v_approval := v2.delegation_current_approval(v_scope, v_goal, v_plan, v_plan_digest);
  IF v_plan IS NULL OR v_approval IS NULL OR v_approval IS DISTINCT FROM request->>'approvalId'
      OR v_plan_digest IS DISTINCT FROM request->>'planDigest' THEN
    RAISE EXCEPTION 'delegation_approval_stale' USING ERRCODE = '42501';
  END IF;
  IF NOT v2.delegation_run_confirmed(v_scope, v_goal, v_approval, v_verdict) THEN
    RAISE EXCEPTION 'delegation_run_unconfirmed' USING ERRCODE = '42501';
  END IF;
  IF v_plan_body->>'scopeEpoch' IS DISTINCT FROM v_head_epoch::text THEN
    RAISE EXCEPTION 'delegation_scope_epoch_stale' USING ERRCODE = '42501';
  END IF;
  IF request#>>'{target,repositoryId}' IS DISTINCT FROM v_env.claims#>>'{target,repositoryId}'
      OR request#>>'{target,repositoryFullName}' IS DISTINCT FROM v_env.claims#>>'{target,repositoryFullName}'
      OR request#>>'{target,baseRef}' IS DISTINCT FROM v_env.claims#>>'{target,baseRef}'
      OR request#>>'{target,installationId}' IS DISTINCT FROM v_env.claims#>>'{target,installationId}'
      OR jsonb_typeof(v_plan_body->'tasks') IS DISTINCT FROM 'array' OR EXISTS (SELECT 1 FROM jsonb_array_elements(v_plan_body->'tasks') t
      WHERE t->>'repositoryId' IS DISTINCT FROM request#>>'{target,alias}'
        OR t->>'baseRevision' IS DISTINCT FROM request#>>'{target,baseRevision}'
        OR v2.delegation_task_target(v_plan_body, t#>>'{path,taskId}', v_env.claims#>>'{target,installationId}') IS NULL) THEN
    RAISE EXCEPTION 'delegation_target_unbound' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_window FROM v2.reasoning_windows w WHERE (w.scope_id, w.window_id) = (v_scope, v_binding.window_id);
  v_authority := v2.delegation_authority(v_env.claims);
  v_input_digest := v2.g5_canonical_digest(jsonb_build_object('goal', request->'goal', 'planId', v_plan,
    'planDigest', v_plan_digest, 'approvalId', v_approval, 'runVerdict', v_verdict, 'windowPurpose', v_purpose,
    'windowId', v_binding.window_id, 'bindingGeneration', v_binding.generation, 'accountId', v_binding.account_id,
    'costCenterId', v_binding.cost_center_id, 'authorityDigest', v_authority));
  SELECT * INTO v_prior FROM v2.delegation_reservations r
    WHERE (r.environment_id, r.logical_run_id, r.window_purpose, r.generation) = (v_env.environment_id, v_run, v_purpose, v_generation);
  IF FOUND THEN
    IF v_prior.input_digest = v_input_digest AND v_prior.envelope_digest = v_env.digest AND v_prior.kill_epoch = v_kill
        AND v_prior.request_digest = v_request_digest THEN
      RETURN v_prior.receipt;
    END IF;
    RAISE EXCEPTION 'delegation_reservation_conflict' USING ERRCODE = '23505';
  END IF;
  IF v_now < v_window.starts_at OR v_now >= v_window.ends_at THEN
    RAISE EXCEPTION 'delegation_window_closed' USING ERRCODE = '42501';
  END IF;
  IF v_generation > 0 THEN
    -- Renewal: the predecessor generation exists, and its signed authority (pins, target, limits, TTL, horizon)
    -- equals the active one. It extends only within the Run's remaining budget, calls and horizon.
    SELECT * INTO v_previous FROM v2.delegation_reservations r
      WHERE (r.environment_id, r.logical_run_id, r.window_purpose, r.generation)
        = (v_env.environment_id, v_run, v_purpose, v_generation - 1);
    IF NOT FOUND OR v_previous.envelope_id <> v_env.envelope_id OR v_previous.authority_digest <> v_authority
        OR (v_previous.goal_id, v_previous.plan_id, v_previous.approval_id) IS DISTINCT FROM (v_goal, v_plan, v_approval) THEN
      RAISE EXCEPTION 'delegation_renewal_not_equivalent' USING ERRCODE = '42501';
    END IF;
    IF v_generation > (v_env.claims#>>'{lifecycle,maxGenerations}')::bigint THEN
      RAISE EXCEPTION 'delegation_renewal_exhausted' USING ERRCODE = '42501';
    END IF;
  ELSIF EXISTS (SELECT 1 FROM v2.delegation_reservations r
      WHERE (r.environment_id, r.logical_run_id, r.window_purpose) = (v_env.environment_id, v_run, v_purpose)) THEN
    RAISE EXCEPTION 'delegation_reservation_conflict' USING ERRCODE = '23505';
  END IF;
  -- One Run at a time for every generation: another lineage's live latest reservation blocks this one.
  IF (SELECT count(DISTINCT r.logical_run_id) FROM v2.delegation_reservations r
      WHERE (r.environment_id, r.envelope_id) = (v_env.environment_id, v_env.envelope_id)
        AND r.logical_run_id <> v_run AND r.window_ends_at > v_now AND r.kill_epoch = v_kill
        AND r.generation = v2.delegation_latest_generation(r.environment_id, r.logical_run_id, r.window_purpose))
      >= (v_limits->>'maxConcurrentRuns')::bigint THEN
    RAISE EXCEPTION 'delegation_concurrency' USING ERRCODE = '42501';
  END IF;
  -- committed + reserved + requested, money and calls, under the account and Run budget locks.
  SELECT m.account_calls, m.account_micros, m.run_calls, m.run_micros
    INTO v_account_calls, v_account_micros, v_run_calls, v_run_micros
    FROM v2.g3_budget_usage(v_binding.account_id, v_scope, v_goal) m;
  SELECT coalesce(sum(r.cap_amount-r.g3_micros),0), coalesce(sum(r.calls-r.g3_calls-r.cli_calls),0)
    INTO v_reserved_micros, v_reserved_calls FROM v2.delegation_live_holds(v_now) r
    WHERE r.account_id=v_binding.account_id AND r.logical_run_id<>v_run;
  SELECT v_account_calls + coalesce(sum(r.cli_calls),0),
         v_run_calls + coalesce(sum(r.cli_calls) FILTER (WHERE (r.scope_id,r.goal_id)=(v_scope,v_goal)),0),
         v_window.calls + coalesce(sum(r.cli_calls) FILTER (WHERE (r.scope_id,r.window_id)=(v_scope,v_binding.window_id)),0)
    INTO v_account_calls, v_run_calls, v_window_calls FROM v2.delegation_reservations r
    WHERE r.account_id=v_binding.account_id;
  v_amount := least((v_limits->>'windowCap')::numeric, v_binding.cap_micros - v_run_micros,
    v_window.openrouter_cap_micros - v_window.reserved_micros);
  v_calls := least((v_limits->>'windowCalls')::numeric, v_binding.max_calls - v_run_calls, v_window.max_calls - v_window_calls);
  SELECT * INTO v_account FROM v2.budget_accounts a WHERE a.account_id = v_binding.account_id;
  IF v_amount <= 0 OR v_calls <= 0
      OR v_account_micros + v_reserved_micros + v_amount > v_account.cap_micros
      OR v_account_calls + v_reserved_calls + v_calls > v_account.max_calls
      OR v2.delegation_envelope_usage(v_env.environment_id,v_env.envelope_id,v_binding.account_id,v_scope,v_goal,v_run,v_now)
        + v_amount > (v_limits->>'totalCap')::bigint THEN
    RAISE EXCEPTION 'delegation_cap_exhausted' USING ERRCODE = '42501';
  END IF;
  v_ends := least(v_window.ends_at, v_now + make_interval(mins => (v_limits->>'windowMinutes')::int), v_env.horizon,
    v_env.expires_at);
  v_receipt := jsonb_build_object('version', 1, 'kind', 'delegation-reservation', 'environmentId', v_env.environment_id,
    'envelopeId', v_env.envelope_id, 'envelopeRevision', v_env.revision, 'envelopeDigest', v_env.digest,
    'revokeEpoch', v_env.revoke_epoch, 'killEpoch', v_kill, 'logicalRunId', v_run, 'windowPurpose', v_purpose,
    'generation', v_generation, 'goal', request->'goal', 'planId', v_plan, 'planDigest', v_plan_digest,
    'approvalId', v_approval, 'runVerdict', v_verdict, 'windowId', v_binding.window_id, 'inputDigest', v_input_digest,
    'requestDigest', v_request_digest, 'capUnit', v_limits->'capUnit', 'capAmount', v_amount, 'calls', v_calls,
    'windowStartsAt', v2.delegation_iso(v_now), 'windowEndsAt', v2.delegation_iso(v_ends));
  INSERT INTO v2.delegation_reservations (environment_id, logical_run_id, window_purpose, generation, envelope_id,
    envelope_revision, envelope_digest, authority_digest, revoke_epoch, kill_epoch, scope_id, goal_id, plan_id,
    plan_digest, approval_id, run_verdict, window_id, account_id, input_digest, request_digest, proof_spki,
    proof_signature, cap_amount, calls, window_starts_at, window_ends_at, receipt)
  VALUES (v_env.environment_id, v_run, v_purpose, v_generation, v_env.envelope_id, v_env.revision, v_env.digest,
    v_authority, v_env.revoke_epoch, v_kill, v_scope, v_goal, v_plan, v_plan_digest, v_approval, v_verdict,
    v_binding.window_id, v_binding.account_id, v_input_digest, v_request_digest, v2.delegation_spki(proof->>'spki'),
    proof->>'signature', v_amount, v_calls, v_now, v_ends, v_receipt);
  RETURN v_receipt;
END $$;
REVOKE ALL ON FUNCTION v2.reserve_delegation(jsonb, jsonb) FROM PUBLIC;

-- Everything a leaf binds to, re-read from authoritative state; with lock_rows it takes the issuance locks.
-- A replay of a committed issuance is 'issued' only when every check below still passes; otherwise it is
-- 'historical' (readback, zero authority). Without a committed issuance a failed check raises.
CREATE FUNCTION v2.delegation_issue_state(request jsonb, lock_rows boolean) RETURNS jsonb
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
  v_binding jsonb;
  v_binding_digest text;
BEGIN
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
    WHERE (i.environment_id, i.logical_run_id, i.window_purpose, i.generation, i.task_id, i.claim_request_id, i.lease_epoch)
      = (v_res.environment_id, v_res.logical_run_id, v_res.window_purpose, v_res.generation, v_task,
        request->>'claimRequestId', (request->>'leaseEpoch')::bigint)
    LIMIT 1;
  SELECT count(*), bool_and(i.retired_at IS NULL AND i.expires_at > v_now) INTO v_existing_count, v_existing_live
    FROM v2.delegation_issuances i
    WHERE (i.environment_id, i.logical_run_id, i.window_purpose, i.generation, i.task_id, i.claim_request_id, i.lease_epoch)
      = (v_res.environment_id, v_res.logical_run_id, v_res.window_purpose, v_res.generation, v_task,
        request->>'claimRequestId', (request->>'leaseEpoch')::bigint);

  IF NOT v2.delegation_envelope_usable(v_env, v_now) THEN v_problem := 'delegation_unavailable';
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
      v_claim_expiry := v_claim.expires_at;
    ELSE
      SELECT * INTO v_lease FROM v2.leases l WHERE (l.scope_id, l.lease_id) = (v_claim.scope_id, v_claim.lease_id);
      -- A released or stop_unconfirmed lease, or another lease epoch, ends the claim's authority.
      IF v_lease.lease_id IS NULL OR v_lease.state IS DISTINCT FROM 'held' OR v_lease.epoch IS DISTINCT FROM v_claim.lease_epoch
          OR v_lease.scope_epoch IS DISTINCT FROM v_claim.scope_epoch THEN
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
    IF NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE m.scope_id = v_res.scope_id AND m.active AND m.role = 'service'
          AND (m.actor_id, m.principal_id) = (v_builder->>'actorId', v_builder->>'principalId')
          AND 'metering' = ANY(m.purposes) AND 'finance' = ANY(m.privileges)) THEN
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
  -- The exact binding of the builder leaf. The issuer signs its digest; commit recomputes it under lock.
  v_binding := jsonb_build_object('version', 1, 'environmentId', v_env.environment_id, 'envelopeDigest', v_env.digest,
    'revokeEpoch', v_env.revoke_epoch, 'killEpoch', v_kill, 'logicalRunId', v_res.logical_run_id,
    'windowPurpose', v_res.window_purpose, 'generation', v_res.generation, 'reservationDigest', v_res.request_digest,
    'goal', v_res.receipt->'goal', 'planId', v_res.plan_id, 'planDigest', v_res.plan_digest,
    'approvalId', v_res.approval_id, 'taskId', v_task, 'repositoryId', v_target->'repositoryId',
    'baseRevision', v_target->'baseRevision', 'scopeEpoch', v_head_epoch,
    'claim', jsonb_build_object('requestId', v_claim.request_id, 'leaseId', v_claim.lease_id,
      'leaseEpoch', COALESCE(v_claim.lease_epoch, 0)));
  v_binding_digest := v2.g5_canonical_digest(v_binding);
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
REVOKE ALL ON FUNCTION v2.delegation_issue_state(jsonb, boolean) FROM PUBLIC;

CREATE FUNCTION v2.delegation_issue_context(request jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF session_user IS DISTINCT FROM 'g5_delegation_issuer' THEN
    RAISE EXCEPTION 'delegation_issuer_denied' USING ERRCODE = '42501';
  END IF;
  RETURN v2.delegation_issue_state(request, false);
END $$;
REVOKE ALL ON FUNCTION v2.delegation_issue_context(jsonb) FROM PUBLIC;

-- A leaf body built by the issuer service matches the authoritative state field by field, including the grant and
-- capability IDs derived from the binding digest. Nothing is inferred.
CREATE FUNCTION v2.delegation_leaf_valid(body jsonb, state jsonb, bound timestamptz, at timestamptz)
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
    AND body->'grantee' = state->'builder'
    AND body#>'{capability,resource}'
      = state->'builderResource'
    AND body#>>'{capability,action}' = 'append'
    AND body#>>'{capability,purpose}' = 'metering'
    AND body->>'grantId' = state#>>'{leafIds,builderGrantId}'
    AND body#>>'{capability,capabilityId}' = state#>>'{leafIds,builderCapabilityId}'
    AND (body->>'issuedAt')::timestamptz <= at
    AND (body->>'issuedAt')::timestamptz >= at - interval '5 minutes'
    AND (body->>'expiresAt')::timestamptz > at
    AND (body->>'expiresAt')::timestamptz <= bound, false)
$$;
REVOKE ALL ON FUNCTION v2.delegation_leaf_valid(jsonb, jsonb, timestamptz, timestamptz) FROM PUBLIC;

CREATE FUNCTION v2.issue_delegated_leaves(request jsonb, binding_digest text, builder_grant jsonb,
  proof jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
  -- Grant rows take the recovery gate FOR UPDATE in their policy guard; take it first, before envelope and claim.
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  v_state := v2.delegation_issue_state(request, true);
  -- awaiting_claim, a committed issuance (replay) or a historical receipt: nothing new is granted.
  IF v_state->>'status' IS DISTINCT FROM 'ready' THEN RETURN v_state; END IF;
  -- The prepared binding (claim, lease epoch, approval, reservation, kill and revoke epochs) is still the current one.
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
    v_now + make_interval(mins => (v_state#>>'{bounds,builderTtlMinutes}')::int),
    (v_state#>>'{bounds,envelopeExpiresAt}')::timestamptz, (v_state#>>'{bounds,horizon}')::timestamptz,
    (v_state#>>'{bounds,windowEndsAt}')::timestamptz, (v_state#>>'{bounds,claimExpiresAt}')::timestamptz);
  IF NOT v2.delegation_leaf_valid(builder_grant, v_state, v_bound, v_now) THEN
    RAISE EXCEPTION 'delegation_leaf_binding' USING ERRCODE = '42501';
  END IF;
  v_prepared := v2.g5_canonical_digest(jsonb_build_object('action', 'issue-delegation', 'bindingDigest', binding_digest,
    'leaves', jsonb_build_array(builder_grant)));
  v_scope := v2.json_scope(v_state->'scope');
  SELECT d.policy_digest INTO v_policy FROM v2.deployment d WHERE d.singleton;
  v_receipt := jsonb_build_object('version', 1, 'kind', 'delegation-issuance', 'binding', v_state->'binding',
    'bindingDigest', binding_digest, 'preparedDigest', v_prepared,
    'leaves', jsonb_build_array(jsonb_build_object('kind', 'builder-usage', 'grant', builder_grant)),
    'usageBinding', jsonb_build_object('path', v_state#>'{binding,goal}', 'billingAccountId', v_state->'billingAccountId',
      'costCenterId', v_state->'costCenterId', 'grant', jsonb_build_object('grantId', builder_grant->'grantId',
        'revision', 1, 'revokeEpoch', 0)),
    'issuedAt', v2.delegation_iso(v_now));
  INSERT INTO v2.grant_epochs (scope_id, grant_id, revision, revoke_epoch, policy_version)
    VALUES (v_scope, builder_grant->>'grantId', 1, 0, builder_grant->>'policyVersion');
  INSERT INTO v2.grants (scope_id, grant_id, revision, revoke_epoch, policy_version,
    grantor_scope, grantor_actor, grantor_principal, grantee_scope, grantee_actor, grantee_principal,
    parent_id, parent_revision, parent_epoch, capability_id, resource_kind, resource_id,
    action, purpose, export_allowed, delegation_allowed, issued_at, expires_at, body, issued_policy_digest)
  VALUES (v_scope, builder_grant->>'grantId', 1, 0, builder_grant->>'policyVersion',
    v_scope, builder_grant#>>'{grantor,actorId}', builder_grant#>>'{grantor,principalId}',
    v_scope, builder_grant#>>'{grantee,actorId}', builder_grant#>>'{grantee,principalId}',
    NULL, NULL, NULL, builder_grant#>>'{capability,capabilityId}', builder_grant#>>'{capability,resource,kind}',
    builder_grant#>>'{capability,resource,resourceId}', builder_grant#>>'{capability,action}', builder_grant#>>'{capability,purpose}',
    false, false, (builder_grant->>'issuedAt')::timestamptz, (builder_grant->>'expiresAt')::timestamptz, builder_grant, v_policy);
  INSERT INTO v2.delegation_issuances (environment_id, logical_run_id, window_purpose, generation, task_id,
    claim_request_id, lease_epoch, kind, lease_id, scope_epoch, repository_id, base_revision, scope_id, goal_id, plan_id,
    envelope_id, envelope_digest, revoke_epoch, kill_epoch, binding_digest, prepared_digest, proof_spki,
    proof_signature, grant_id, expires_at, receipt)
  VALUES (v_state#>>'{binding,environmentId}', v_state#>>'{binding,logicalRunId}', v_state#>>'{binding,windowPurpose}',
    (v_state#>>'{binding,generation}')::bigint, v_state#>>'{binding,taskId}', v_state#>>'{binding,claim,requestId}',
    (v_state#>>'{binding,claim,leaseEpoch}')::bigint, 'builder-usage', v_state#>>'{binding,claim,leaseId}',
    (v_state#>>'{binding,scopeEpoch}')::bigint, v_state#>>'{binding,repositoryId}', v_state#>>'{binding,baseRevision}',
    v_scope, v_state#>>'{binding,goal,goalId}', v_state#>>'{binding,planId}', v_env.envelope_id, v_env.digest,
    (v_state#>>'{binding,revokeEpoch}')::bigint, (v_state#>>'{binding,killEpoch}')::bigint, binding_digest, v_prepared,
    v2.delegation_spki(proof->>'spki'), proof->>'signature', builder_grant->>'grantId',
    (builder_grant->>'expiresAt')::timestamptz, v_receipt);
  RETURN jsonb_build_object('status', 'issued', 'receipt', v_receipt);
END $$;
REVOKE ALL ON FUNCTION v2.issue_delegated_leaves(jsonb, text, jsonb, jsonb) FROM PUBLIC;

-- The consumer check, called by builder metering with the real execution request in its own metering transaction,
-- before the policy gate. It reads; it never locks a claim or writes a grant row.
-- reservation: the leaf's full binding is current (claim, lease, approval, Run confirmation, scope epoch,
--   repository, envelope, kill epoch, latest generation, window).
-- settlement: the leaf was issued for exactly this claim, lease epoch, task and Goal; the reservation that used it
--   already passed the full check, and a stop after lease release must still settle.
-- Returns the issuer proofs so the caller verifies the Ed25519 signatures against the pinned key.
CREATE FUNCTION v2.delegated_usage_check(grant_key text, request jsonb, mode text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_now timestamptz := clock_timestamp();
  v_scope text := v2.json_scope(request#>'{path,scope}');
  v_issue v2.delegation_issuances%ROWTYPE;
  v_res v2.delegation_reservations%ROWTYPE;
  v_env v2.delegation_envelopes%ROWTYPE;
  v_current v2.delegation_envelopes%ROWTYPE;
  v_claim v2.scheduler_claims%ROWTYPE;
  v_lease v2.leases%ROWTYPE;
  v_head_epoch bigint;
  v_problem text;
BEGIN
  IF NOT pg_has_role(session_user, 'v2_app', 'MEMBER') OR mode NOT IN ('reservation', 'settlement') THEN
    RAISE EXCEPTION 'delegation_consumer_denied' USING ERRCODE = '42501';
  END IF;
  IF v_scope IS DISTINCT FROM v2.selected_scope() THEN RETURN jsonb_build_object('ok',false,'reason','delegation_scope_denied'); END IF;
  SELECT * INTO v_issue FROM v2.delegation_issuances i
    WHERE (i.scope_id, i.grant_id, i.kind) = (v_scope, grant_key, 'builder-usage');
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'delegation_leaf_unknown');
  END IF;
  SELECT * INTO v_res FROM v2.delegation_reservations r
    WHERE (r.environment_id, r.logical_run_id, r.window_purpose, r.generation)
      = (v_issue.environment_id, v_issue.logical_run_id, v_issue.window_purpose, v_issue.generation);
  SELECT * INTO v_env FROM v2.delegation_envelopes e WHERE (e.environment_id, e.digest) = (v_issue.environment_id, v_issue.envelope_digest);
  IF (request#>>'{path,goalId}', request#>>'{path,planId}', request#>>'{path,taskId}', request->>'claimRequestId',
        (request->>'leaseEpoch')::bigint)
      IS DISTINCT FROM (v_issue.goal_id::text, v_issue.plan_id::text, v_issue.task_id::text, v_issue.claim_request_id::text,
        v_issue.lease_epoch::bigint)
      OR (v_issue.lease_id IS NOT NULL AND request->>'leaseId' IS DISTINCT FROM v_issue.lease_id)
      OR (request->>'approvalId', request->>'planDigest') IS DISTINCT FROM (v_res.approval_id::text, v_res.plan_digest::text)
      OR (request->>'scopeEpoch')::bigint IS DISTINCT FROM v_issue.scope_epoch
      OR request->>'repositoryId' IS DISTINCT FROM v_issue.repository_id THEN
    v_problem := 'delegation_leaf_other_claim';
  ELSIF mode = 'reservation' THEN
    PERFORM v2.delegation_lock_head(v_scope,v_issue.goal_id);
    v_now := clock_timestamp();
    SELECT * INTO v_current FROM v2.delegation_envelopes e
      WHERE (e.environment_id, e.envelope_id) = (v_issue.environment_id, v_issue.envelope_id) ORDER BY e.revision DESC LIMIT 1;
    SELECT * INTO v_claim FROM v2.scheduler_claims c
      WHERE (c.scope_id, c.goal_id, c.plan_id, c.task_id) = (v_issue.scope_id, v_issue.goal_id, v_issue.plan_id, v_issue.task_id)
        AND c.disposition IN ('active', 'leased');
    SELECT h.scope_epoch INTO v_head_epoch FROM v2.goal_heads h
      WHERE (h.scope_id, h.goal_id, h.plan_id) = (v_issue.scope_id, v_issue.goal_id, v_issue.plan_id)
        AND h.admission_open AND NOT h.workflow_fenced;
    IF v_issue.retired_at IS NOT NULL OR v_issue.expires_at <= v_now OR v_current.digest IS DISTINCT FROM v_issue.envelope_digest
        OR v_current.revoke_epoch IS DISTINCT FROM v_issue.revoke_epoch OR NOT v2.delegation_envelope_usable(v_current, v_now)
        OR v_issue.kill_epoch IS DISTINCT FROM v2.delegation_kill_epoch() OR v_res.kill_epoch IS DISTINCT FROM v_issue.kill_epoch
        OR v_res.generation IS DISTINCT FROM v2.delegation_latest_generation(v_res.environment_id, v_res.logical_run_id,
          v_res.window_purpose)
        OR v_now >= v_res.window_ends_at THEN
      v_problem := 'delegation_leaf_inactive';
    ELSIF v_claim.request_id IS DISTINCT FROM v_issue.claim_request_id
        OR COALESCE(v_claim.lease_epoch, 0) IS DISTINCT FROM v_issue.lease_epoch
        OR v_claim.lease_id IS DISTINCT FROM v_issue.lease_id
        OR v_claim.scope_epoch IS DISTINCT FROM v_issue.scope_epoch
        OR (v_claim.approval_id, v_claim.plan_digest) IS DISTINCT FROM (v_res.approval_id, v_res.plan_digest) THEN
      v_problem := 'delegation_claim_changed';
    ELSIF v2.delegation_current_approval(v_issue.scope_id, v_issue.goal_id, v_issue.plan_id, v_res.plan_digest)
          IS DISTINCT FROM v_res.approval_id::text
        OR NOT v2.delegation_run_confirmed(v_issue.scope_id, v_issue.goal_id, v_res.approval_id, v_res.run_verdict)
        OR v_head_epoch IS DISTINCT FROM v_issue.scope_epoch THEN
      v_problem := 'delegation_approval_stale';
    ELSIF v_issue.lease_id IS NOT NULL THEN
      SELECT * INTO v_lease FROM v2.leases l WHERE (l.scope_id, l.lease_id) = (v_issue.scope_id, v_issue.lease_id);
      IF v_lease.state IS DISTINCT FROM 'held' OR v_lease.epoch IS DISTINCT FROM v_issue.lease_epoch
          OR v_lease.expires_at <= v_now THEN
        v_problem := 'delegation_lease_inactive';
      END IF;
    ELSIF v_claim.expires_at <= v_now THEN
      v_problem := 'delegation_claim_changed';
    END IF;
  END IF;
  IF v_problem IS NOT NULL THEN RETURN jsonb_build_object('ok', false, 'reason', v_problem); END IF;
  RETURN jsonb_build_object('ok', true, 'keyDigest', v2.delegation_role(v_env.claims, 'issuer')->>'keyDigest',
    'reservation', jsonb_build_object('digest', v_res.request_digest, 'spki', encode(v_res.proof_spki, 'base64'),
      'signature', v_res.proof_signature),
    'issuance', jsonb_build_object('digest', v_issue.prepared_digest, 'spki', encode(v_issue.proof_spki, 'base64'),
      'signature', v_issue.proof_signature));
END $$;
REVOKE ALL ON FUNCTION v2.delegated_usage_check(text, jsonb, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.delegated_usage_check(text, jsonb, text) TO v2_app;

DO $$
BEGIN
  IF current_setting('g5.delegation_opt_in', true) = 'on' THEN
    GRANT USAGE ON SCHEMA v2 TO g5_delegation_attestor;
    GRANT EXECUTE ON FUNCTION v2.reserve_delegation(jsonb,jsonb), v2.issue_delegated_leaves(jsonb,text,jsonb,jsonb)
      TO g5_delegation_attestor;
    GRANT USAGE ON SCHEMA v2 TO g5_delegation_issuer;
    GRANT EXECUTE ON FUNCTION v2.delegation_issue_context(jsonb), v2.delegation_environment() TO g5_delegation_issuer;
    GRANT SELECT ON v2.delegation_envelopes, v2.delegation_reservations, v2.delegation_issuances TO g5_delegation_issuer;
  END IF;
END $$;

-- Preserve 0070 broker, legacy attribution and window fences. Include delegated holds under the same budget lock.
CREATE OR REPLACE FUNCTION v2.reserve_g3(window_key text, invocation_key text, ceiling_micros integer) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
DECLARE
  scope_key text := v2.selected_scope();
  usage v2.usage_reservations%ROWTYPE;
  target v2.budget_window_bindings%ROWTYPE;
  account v2.budget_accounts%ROWTYPE;
  previous v2.g3_reservations%ROWTYPE;
  account_calls bigint;
  account_micros numeric;
  run_calls bigint;
  run_micros numeric;
  now_at timestamptz;
  envelope v2.delegation_envelopes%ROWTYPE;
  own_hold v2.delegation_reservations%ROWTYPE;
  held_calls numeric;
  held_micros numeric;
  held_run_calls numeric;
  held_run_micros numeric;
  cli_window_calls numeric;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed'
    OR NOT (v2.owned(scope_key,'command') AND v2.owned(scope_key,'finance')) THEN RETURN false; END IF;
  SELECT * INTO usage FROM v2.usage_reservations u
    WHERE (u.scope_id,u.invocation_id)=(scope_key,invocation_key);
  IF NOT FOUND THEN RETURN false; END IF;
  IF EXISTS (SELECT 1 FROM v2.pilot_window_owners p WHERE (p.scope_id,p.window_id)=(scope_key,window_key)
    AND p.goal_id IS DISTINCT FROM usage.goal_id) THEN RETURN false; END IF;
  PERFORM v2.lock_budget(usage.account_id,scope_key,usage.goal_id);
  SELECT * INTO target FROM v2.budget_window_bindings b
    WHERE (b.scope_id,b.window_id)=(scope_key,window_key);
  IF FOUND THEN
    IF target.account_id <> usage.account_id OR target.goal_id IS DISTINCT FROM usage.goal_id
      OR target.cost_center_id IS DISTINCT FROM usage.body->>'costCenterId' THEN RETURN false; END IF;
  ELSE
    IF EXISTS (SELECT 1 FROM v2.budget_window_bindings b
      WHERE b.scope_id=scope_key AND b.goal_id=usage.goal_id) THEN RETURN false; END IF;
    -- Old per-run rows predate the explicit pin. Verify their T1 alias;
    -- the shared legacy ID needs unambiguous historical reservation evidence.
    IF EXISTS (SELECT 1 FROM v2.tool_manifests m
      WHERE m.scope_id=scope_key AND m.manifest_id='reasoning-launcher-openrouter'
        AND m.manifest_version LIKE 'launcher-v1%'
        AND m.body->>'budgetScopeId'=window_key) THEN
      IF window_key='g5-pilot' THEN
        IF NOT v2.owns_legacy_pilot_window(scope_key,usage.goal_id,usage.account_id) THEN RETURN false; END IF;
      ELSIF NOT EXISTS (SELECT 1 FROM v2.request_bindings b
        WHERE b.scope_id=scope_key AND b.goal_id=usage.goal_id AND b.request_namespace='g5-pilot'
        AND window_key=CASE WHEN b.request_id LIKE 'pilot-%' THEN 'w-'||substr(b.request_id,7)
          ELSE 'run-'||encode(sha256(convert_to(to_json(b.request_id)::text,'UTF8')),'hex') END) THEN
        RETURN false;
      END IF;
    END IF;
  END IF;
  SELECT * INTO previous FROM v2.g3_reservations r
    WHERE (r.scope_id,r.invocation_id)=(scope_key,invocation_key);
  -- A reservation is also a dispatch fence. A replay may settle it, but may
  -- never start a second provider call.
  IF FOUND THEN RETURN false; END IF;

  SELECT * INTO account FROM v2.budget_accounts a WHERE a.account_id=usage.account_id;
  IF FOUND THEN
    SELECT m.account_calls,m.account_micros,m.run_calls,m.run_micros
    INTO account_calls,account_micros,run_calls,run_micros
    FROM v2.g3_budget_usage(usage.account_id,scope_key,usage.goal_id) m;
    SELECT r.* INTO own_hold FROM v2.delegation_live_holds(clock_timestamp()) r
      WHERE (r.scope_id,r.window_id,r.goal_id,r.account_id)=(scope_key,window_key,usage.goal_id,usage.account_id);
    IF FOUND AND (own_hold.g3_calls + own_hold.cli_calls >= own_hold.calls
        OR own_hold.g3_micros + ceiling_micros > own_hold.cap_amount) THEN RETURN false; END IF;
    -- A booking outside its own hold still spends every current envelope covering this Run.
    -- Lock in stable order after the account lock, as reserve_delegation does.
    FOR envelope IN SELECT e.* FROM v2.delegation_envelopes e
      WHERE e.revoked_at IS NULL AND NOT EXISTS (SELECT FROM v2.delegation_envelopes newer
        WHERE (newer.environment_id,newer.envelope_id)=(e.environment_id,e.envelope_id) AND newer.revision>e.revision)
        AND EXISTS (SELECT FROM v2.delegation_reservations r
          WHERE (r.environment_id,r.envelope_id,r.account_id,r.scope_id,r.goal_id)
            =(e.environment_id,e.envelope_id,usage.account_id,scope_key,usage.goal_id))
      ORDER BY e.environment_id,e.envelope_id FOR UPDATE
    LOOP
      now_at := clock_timestamp();
      CONTINUE WHEN now_at < envelope.not_before OR now_at >= least(envelope.expires_at,envelope.horizon);
      IF v2.delegation_envelope_usage(envelope.environment_id,envelope.envelope_id,usage.account_id,scope_key,
          usage.goal_id,NULL,now_at) + (CASE WHEN own_hold.envelope_digest=envelope.digest THEN 0 ELSE ceiling_micros END)
          > (envelope.claims#>>'{limits,totalCap}')::bigint THEN RETURN false; END IF;
    END LOOP;
    SELECT coalesce(sum(r.calls-r.g3_calls-r.cli_calls),0),coalesce(sum(r.cap_amount-r.g3_micros),0),
       coalesce(sum(r.calls-r.g3_calls-r.cli_calls) FILTER (WHERE (r.scope_id,r.goal_id)=(scope_key,usage.goal_id)),0),
       coalesce(sum(r.cap_amount-r.g3_micros) FILTER (WHERE (r.scope_id,r.goal_id)=(scope_key,usage.goal_id)),0)
      INTO held_calls,held_micros,held_run_calls,held_run_micros FROM v2.delegation_live_holds(clock_timestamp()) r
      WHERE r.account_id=usage.account_id AND r.request_digest IS DISTINCT FROM own_hold.request_digest;
    SELECT account_calls + held_calls + coalesce(sum(r.cli_calls),0),
           run_calls + held_run_calls + coalesce(sum(r.cli_calls) FILTER (WHERE (r.scope_id,r.goal_id)=(scope_key,usage.goal_id)),0),
           coalesce(sum(r.cli_calls) FILTER (WHERE (r.scope_id,r.window_id)=(scope_key,window_key)),0)
      INTO account_calls,run_calls,cli_window_calls FROM v2.delegation_reservations r WHERE r.account_id=usage.account_id;
    account_micros := account_micros + held_micros;
    run_micros := run_micros + held_run_micros;
    IF account_calls >= account.max_calls OR account_micros+ceiling_micros > account.cap_micros
      OR (target.window_id IS NOT NULL AND
        (run_calls >= target.max_calls OR run_micros+ceiling_micros > target.cap_micros)) THEN RETURN false; END IF;
  END IF;

  now_at := clock_timestamp();
  UPDATE v2.reasoning_windows w SET calls=w.calls+1, reserved_micros=w.reserved_micros+ceiling_micros
    WHERE (w.scope_id,w.window_id,w.lane)=(scope_key,window_key,'g3')
      AND ceiling_micros BETWEEN 0 AND w.openrouter_cap_micros-w.reserved_micros
      AND now_at >= w.starts_at AND now_at < w.ends_at AND w.calls + coalesce(cli_window_calls,0) < w.max_calls;
  IF NOT FOUND THEN RETURN false; END IF;
  INSERT INTO v2.g3_reservations(scope_id,invocation_id,window_id,micros)
    VALUES (scope_key,invocation_key,window_key,ceiling_micros);
  IF own_hold.environment_id IS NOT NULL THEN
    UPDATE v2.delegation_reservations r SET g3_calls=r.g3_calls+1,g3_micros=r.g3_micros+ceiling_micros
      WHERE (r.environment_id,r.logical_run_id,r.window_purpose,r.generation)
        =(own_hold.environment_id,own_hold.logical_run_id,own_hold.window_purpose,own_hold.generation);
  END IF;
  RETURN true;
END
$$;

-- The stock gate inserts its allow before the matching ledger record (0076). AFTER INSERT runs once
-- for a new reservation, including concurrent ON CONFLICT replays. A settlement has no call debit.
CREATE POLICY delegation_usage_allow ON v2.policy_decisions FOR SELECT TO v2_owner USING
  (scope_id=v2.selected_scope() AND operation='usage.append' AND outcome='allow' AND usage_record_id IS NOT NULL);
CREATE FUNCTION v2.delegation_debit_cli() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
  issued v2.delegation_issuances%ROWTYPE;
BEGIN
  SELECT i.* INTO issued FROM v2.policy_decisions d JOIN v2.delegation_issuances i USING(scope_id,grant_id)
    WHERE (d.scope_id,d.invocation_id,d.usage_record_id)=(NEW.scope_id,NEW.invocation_id,NEW.record_id);
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM v2.lock_budget(NEW.account_id,issued.scope_id,issued.goal_id);
  UPDATE v2.delegation_reservations r SET cli_calls=r.cli_calls+1
    WHERE (r.environment_id,r.logical_run_id,r.window_purpose,r.generation)
        =(issued.environment_id,issued.logical_run_id,issued.window_purpose,issued.generation)
      AND r.account_id=NEW.account_id AND r.cli_calls+r.g3_calls<r.calls
      AND EXISTS (SELECT 1 FROM v2.reasoning_windows w WHERE (w.scope_id,w.window_id,w.lane)=(r.scope_id,r.window_id,'g3')
        AND w.starts_at<=clock_timestamp() AND w.ends_at>clock_timestamp() AND w.calls +
          (SELECT coalesce(sum(debits.cli_calls),0) FROM v2.delegation_reservations debits
            WHERE (debits.scope_id,debits.window_id)=(r.scope_id,r.window_id)) < w.max_calls)
      AND r.generation=v2.delegation_latest_generation(r.environment_id,r.logical_run_id,r.window_purpose)
      AND r.window_ends_at>clock_timestamp() AND r.kill_epoch=v2.delegation_kill_epoch();
  IF NOT FOUND THEN RAISE EXCEPTION 'delegation_cap_exhausted' USING ERRCODE='42501'; END IF;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION v2.delegation_debit_cli() FROM PUBLIC;
CREATE TRIGGER delegation_debit_cli AFTER INSERT ON v2.usage_ledger
  FOR EACH ROW WHEN (NEW.kind='reservation' AND NEW.body#>>'{invocation,route}'='codex_cli')
  EXECUTE FUNCTION v2.delegation_debit_cli();
