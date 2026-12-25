-- #575 TGP-P2a: critique attestation for the Telegram Duyệt path (design night/tgfull-design.md §3 option A).
--
-- The Telegram principal never exports evidence (evidence.export stays cli/api/worker). A pinned critique verifier, an
-- independent worker principal, runs the full plan critique for one review ticket and signs a receipt (Ed25519 over the
-- ASCII of the canonical claims digest). PostgreSQL has no Ed25519: it checks that the presented public key is the
-- pinned one and stores the proof; Node verifies the signature before recording and again at consumption
-- (src/persistence/critique-attestation.ts).
--
-- Freshness fence: v2.critique_evidence_fence digests the full authoritative rows behind every scheduled and cited
-- source (artifact, lineage links, documents, sources, Goal evidence binding). The verifier records that digest after
-- reading the same rows before and after its critique; the decision transaction recomputes it under the Goal head lock
-- and consumes the attestation only when it is unchanged and complete. A source whose observation is not derivable
-- from these rows yields complete=false, so nothing is attested or consumed.
--
-- Only definer entries reach the two tables. Reads by the definers are limited by session conditions: a pinned verifier
-- worker session, or the Telegram Owner session of the Goal being decided.

CREATE TABLE v2.critique_verifier_pins (
  environment_id v2.id NOT NULL,
  pin_id v2.id NOT NULL,
  scope_id text NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  purpose text NOT NULL CHECK (purpose = 'critique-verify'),
  key_digest v2.digest NOT NULL,
  epoch v2.counter NOT NULL CHECK (epoch > 0),
  enrolled_at timestamptz NOT NULL,
  revoked_at timestamptz,
  PRIMARY KEY (environment_id, pin_id),
  UNIQUE (environment_id, key_digest)
);
-- One live pin per verifier subject; a revoked subject re-enrolls under a new pin id and a new key.
CREATE UNIQUE INDEX critique_verifier_live_actor ON v2.critique_verifier_pins (environment_id, actor_id) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX critique_verifier_live_principal ON v2.critique_verifier_pins (environment_id, principal_id) WHERE revoked_at IS NULL;

CREATE TABLE v2.critique_attestations (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  review_id uuid NOT NULL,
  decision text NOT NULL CHECK (decision = 'approve'),
  attestation_id v2.id NOT NULL,
  environment_id v2.id NOT NULL,
  pin_id v2.id NOT NULL,
  pin_epoch v2.counter NOT NULL,
  nonce v2.digest NOT NULL,
  digest v2.digest NOT NULL,
  claims jsonb NOT NULL,
  proof_spki text NOT NULL CHECK (proof_spki ~ '^[A-Za-z0-9_-]{40,200}$'),
  proof_signature text NOT NULL CHECK (proof_signature ~ '^[A-Za-z0-9_-]{85}[AQgw]$'),
  fence_digest v2.digest NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  recorded_at timestamptz NOT NULL,
  consumed_command_id v2.id,
  consumed_at timestamptz,
  PRIMARY KEY (scope_id, goal_id, review_id, decision, attestation_id),
  UNIQUE (environment_id, attestation_id),
  UNIQUE (environment_id, nonce),
  UNIQUE (digest),
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '5 minutes'),
  CHECK ((consumed_command_id IS NULL) = (consumed_at IS NULL)),
  FOREIGN KEY (environment_id, pin_id) REFERENCES v2.critique_verifier_pins,
  FOREIGN KEY (scope_id, goal_id, review_id) REFERENCES v2.owner_reviews
);
-- One Duyệt consumes at most one attestation per ticket.
CREATE UNIQUE INDEX critique_attestation_consumed_once ON v2.critique_attestations (scope_id, goal_id, review_id, decision)
  WHERE consumed_at IS NOT NULL;

REVOKE ALL ON v2.critique_verifier_pins, v2.critique_attestations FROM PUBLIC;
ALTER TABLE v2.critique_verifier_pins ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.critique_verifier_pins FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.critique_attestations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.critique_attestations FORCE ROW LEVEL SECURITY;
CREATE POLICY critique_definer ON v2.critique_verifier_pins TO v2_owner
  USING (environment_id = v2.delegation_environment()) WITH CHECK (environment_id = v2.delegation_environment());
CREATE POLICY critique_definer ON v2.critique_attestations TO v2_owner
  USING (environment_id = v2.delegation_environment()) WITH CHECK (environment_id = v2.delegation_environment());

-- A pin moves forward only: enrolled → revoked with the next epoch. An attestation changes once, when consumed.
CREATE FUNCTION v2.critique_pin_forward() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE' OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.epoch <> OLD.epoch + 1
      OR (NEW.environment_id, NEW.pin_id, NEW.scope_id, NEW.actor_id, NEW.principal_id, NEW.purpose, NEW.key_digest,
        NEW.enrolled_at) IS DISTINCT FROM (OLD.environment_id, OLD.pin_id, OLD.scope_id, OLD.actor_id, OLD.principal_id,
        OLD.purpose, OLD.key_digest, OLD.enrolled_at) THEN
    RAISE EXCEPTION 'critique verifier pin cannot go backwards' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION v2.critique_pin_forward() FROM PUBLIC;
CREATE TRIGGER critique_pin_forward BEFORE UPDATE OR DELETE ON v2.critique_verifier_pins
  FOR EACH ROW EXECUTE FUNCTION v2.critique_pin_forward();

CREATE FUNCTION v2.critique_attestation_forward() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE' OR OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL
      OR (NEW.scope_id, NEW.goal_id, NEW.review_id, NEW.decision, NEW.attestation_id, NEW.environment_id, NEW.pin_id,
        NEW.pin_epoch, NEW.nonce, NEW.digest, NEW.claims, NEW.proof_spki, NEW.proof_signature, NEW.fence_digest,
        NEW.issued_at, NEW.expires_at, NEW.recorded_at)
      IS DISTINCT FROM (OLD.scope_id, OLD.goal_id, OLD.review_id, OLD.decision, OLD.attestation_id, OLD.environment_id,
        OLD.pin_id, OLD.pin_epoch, OLD.nonce, OLD.digest, OLD.claims, OLD.proof_spki, OLD.proof_signature,
        OLD.fence_digest, OLD.issued_at, OLD.expires_at, OLD.recorded_at) THEN
    RAISE EXCEPTION 'critique attestation is consumed once and never changed' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION v2.critique_attestation_forward() FROM PUBLIC;
CREATE TRIGGER critique_attestation_forward BEFORE UPDATE OR DELETE ON v2.critique_attestations
  FOR EACH ROW EXECUTE FUNCTION v2.critique_attestation_forward();

-- The active pin of the calling worker session, or no row.
CREATE FUNCTION v2.critique_verifier_session() RETURNS SETOF v2.critique_verifier_pins
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT p.* FROM v2.critique_verifier_pins p
  WHERE v2.setting('channel') = 'worker' AND v2.setting('role') = 'service'
    AND p.environment_id = v2.delegation_environment() AND p.revoked_at IS NULL
    AND (p.actor_id, p.principal_id, p.scope_id) = (v2.setting('actor'), v2.setting('principal'), v2.selected_scope())
$$;
REVOKE ALL ON FUNCTION v2.critique_verifier_session() FROM PUBLIC;

-- Definer reads are limited to two sessions. The Telegram Owner of the Goal being decided:
CREATE FUNCTION v2.critique_owner_reads(target_scope text, target_goal text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE(target_scope = v2.selected_scope() AND v2.owned(target_scope, 'command') AND v2.setting('role') = 'owner'
    AND v2.setting('channel') = 'gogo_telegram'
    AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id, g.goal_id, g.owner_actor, g.owner_id)
      = (target_scope, target_goal, v2.setting('actor'), v2.setting('principal'))), false)
$$;
REVOKE ALL ON FUNCTION v2.critique_owner_reads(text, text) FROM PUBLIC;

-- and a pinned verifier worker in its selected scope. Alone this reaches only the review tickets, which the
-- definers use to find an open Telegram ticket before they read anything else of a Goal.
CREATE FUNCTION v2.critique_verifier_ticket_reads(target_scope text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE(target_scope = v2.selected_scope()
    AND (v2.owned(target_scope, 'command') OR v2.owned(target_scope, 'dispatch'))
    AND EXISTS (SELECT 1 FROM v2.critique_verifier_session()), false)
$$;
REVOKE ALL ON FUNCTION v2.critique_verifier_ticket_reads(text) FROM PUBLIC;

CREATE POLICY critique_attestation_read ON v2.owner_reviews FOR SELECT TO v2_owner
  USING (v2.critique_owner_reads(scope_id, goal_id) OR v2.critique_verifier_ticket_reads(scope_id));
CREATE POLICY critique_attestation_read ON v2.owner_review_responses FOR SELECT TO v2_owner
  USING (v2.critique_owner_reads(scope_id, goal_id) OR v2.critique_verifier_ticket_reads(scope_id));

-- An open Telegram plan ticket of the Goal: no response, not expired, an Approve button.
CREATE FUNCTION v2.critique_open_ticket(target_scope text, target_goal text, target_review uuid DEFAULT NULL) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.owner_reviews r
    WHERE (r.scope_id, r.goal_id) = (target_scope, target_goal) AND (target_review IS NULL OR r.review_id = target_review)
      AND jsonb_typeof(r.body->'telegram') = 'object' AND jsonb_typeof(r.body->'plan') = 'object'
      AND (r.body->>'expiresAt')::timestamptz > clock_timestamp()
      AND EXISTS (SELECT 1 FROM jsonb_array_elements(r.body->'buttons') b WHERE b->>'kind' = 'approve')
      AND NOT EXISTS (SELECT 1 FROM v2.owner_review_responses s WHERE (s.scope_id, s.goal_id, s.review_id) = (r.scope_id, r.goal_id, r.review_id)))
$$;
REVOKE ALL ON FUNCTION v2.critique_open_ticket(text, text, uuid) FROM PUBLIC;

-- Everything else of a Goal: its Telegram Owner, or the verifier only while that Goal has an open Telegram ticket.
CREATE FUNCTION v2.critique_attestation_reads(target_scope text, target_goal text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT v2.critique_owner_reads(target_scope, target_goal)
    OR (v2.critique_verifier_ticket_reads(target_scope) AND v2.critique_open_ticket(target_scope, target_goal))
$$;
REVOKE ALL ON FUNCTION v2.critique_attestation_reads(text, text) FROM PUBLIC;

CREATE POLICY critique_attestation_read ON v2.goal_heads FOR SELECT TO v2_owner
  USING (v2.critique_attestation_reads(scope_id, goal_id));
CREATE POLICY critique_attestation_read ON v2.plan_critique_entries FOR SELECT TO v2_owner
  USING (v2.critique_attestation_reads(scope_id, goal_id));
CREATE POLICY critique_attestation_read ON v2.goal_evidence_bindings FOR SELECT TO v2_owner
  USING (v2.critique_attestation_reads(scope_id, goal_id));

-- The authoritative watermark of every source the attested critique of one exact plan scheduled or cited.
-- Full rows are digested (timestamps in UTC), so a change that does not bump a revision still moves the fence.
-- Each source also carries the verifier's authorization over it: every grant row naming the verifier as grantee for
-- read or export of that brain, source or document, with its epoch row and whether v2.live_grant holds it now
-- (grantor membership, denials, expiry and parent chain included), plus the verifier's membership row. A revoke,
-- denial, grantor removal, expiry or membership change of any grant the collector could have used moves the digest.
-- A source with no live grant is incomplete.
CREATE FUNCTION v2.critique_evidence_fence(goal_scope text, goal_key text, plan_key text, plan_hash text,
  verifier_actor text, verifier_principal text, verifier_scope text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  grant_facts jsonb;
  live_grants integer;
  grant_until timestamptz;
  verifier_member text;
  item jsonb;
  facts jsonb := '[]'::jsonb;
  complete boolean := true;
  fresh timestamptz;
  source_scope text;
  row_hash text;
  links jsonb;
  linked integer;
  matched integer;
  binding text;
  source_fresh timestamptz;
BEGIN
  IF NOT v2.critique_attestation_reads(goal_scope, goal_key) THEN
    RAISE EXCEPTION 'critique_attestation_denied' USING ERRCODE = '42501';
  END IF;
  FOR item IN
    SELECT DISTINCT s.value FROM (
      SELECT jsonb_array_elements(e.body->'evidence') AS value FROM v2.plan_critique_entries e
      WHERE (e.scope_id, e.goal_id, e.plan_id, e.plan_digest, e.entry_id) = (goal_scope, goal_key, plan_key, plan_hash, 'schedule')
        AND e.attested
      UNION
      SELECT e.body->'source' FROM v2.plan_critique_entries e
      WHERE (e.scope_id, e.goal_id, e.plan_id, e.plan_digest) = (goal_scope, goal_key, plan_key, plan_hash)
        AND e.attested AND e.body ? 'source'
    ) s ORDER BY s.value
  LOOP
    source_scope := v2.json_scope(item->'scope');
    SELECT encode(sha256(convert_to(to_jsonb(a)::text, 'UTF8')), 'hex') INTO row_hash FROM v2.artifacts a
    WHERE (a.scope_id, a.brain_id, a.evidence_id, a.revision, a.digest)
      = (source_scope, item->>'brain', item#>>'{ref,evidenceId}', (item#>>'{ref,revision}')::bigint, item#>>'{ref,digest}');
    SELECT COALESCE(jsonb_agg(jsonb_build_array(
        encode(sha256(convert_to(to_jsonb(l)::text, 'UTF8')), 'hex'),
        encode(sha256(convert_to(to_jsonb(d)::text, 'UTF8')), 'hex'),
        encode(sha256(convert_to(to_jsonb(r)::text, 'UTF8')), 'hex'))
        ORDER BY l.document_scope_id, l.document_brain_id, l.document_id), '[]'::jsonb),
      count(*),
      count(*) FILTER (WHERE d.document_id IS NOT NULL AND r.source_id IS NOT NULL
        AND (d.document_revision, d.document_digest, d.source_revision)
          = (l.document_revision, l.document_digest, l.source_revision)),
      min(least(d.expires_at, (d.body->>'freshUntil')::timestamptz))
      INTO links, linked, matched, source_fresh
    FROM v2.artifact_documents l
    LEFT JOIN v2.documents d ON (d.scope_id, d.brain_id, d.document_id) = (l.document_scope_id, l.document_brain_id, l.document_id)
    LEFT JOIN v2.sources r ON (r.scope_id, r.brain_id, r.source_id, r.source_revision)
      = (d.scope_id, d.brain_id, d.source_id, d.source_revision)
    WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision)
      = (source_scope, item->>'brain', item#>>'{ref,evidenceId}', (item#>>'{ref,revision}')::bigint);
    SELECT encode(sha256(convert_to(to_jsonb(b)::text, 'UTF8')), 'hex') INTO binding FROM v2.goal_evidence_bindings b
    WHERE (b.scope_id, b.goal_id, b.artifact_scope_id, b.brain_id, b.evidence_id, b.revision, b.digest)
      = (goal_scope, goal_key, source_scope, item->>'brain', item#>>'{ref,evidenceId}', (item#>>'{ref,revision}')::bigint,
        item#>>'{ref,digest}');
    WITH candidate AS (
      SELECT g, e, v2.live_grant(g.scope_id, g.grant_id, g.revision, g.revoke_epoch, verifier_actor, verifier_principal,
          verifier_scope, g.resource_kind, g.resource_id, g.action, g.purpose) AS live
      FROM v2.grants g JOIN v2.grant_epochs e ON (e.scope_id, e.grant_id) = (g.scope_id, g.grant_id)
      WHERE g.scope_id = source_scope AND (g.grantee_actor, g.grantee_principal, g.grantee_scope)
          = (verifier_actor, verifier_principal, verifier_scope)
        AND g.action IN ('read', 'export')
        AND ((g.resource_kind = 'brain' AND g.resource_id = item->>'brain')
          OR (g.resource_kind = 'document' AND g.resource_id IN (SELECT l.document_id FROM v2.artifact_documents l
            WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision)
              = (source_scope, item->>'brain', item#>>'{ref,evidenceId}', (item#>>'{ref,revision}')::bigint)))
          OR (g.resource_kind = 'source' AND g.resource_id IN (SELECT d.source_id FROM v2.artifact_documents l
            JOIN v2.documents d ON (d.scope_id, d.brain_id, d.document_id) = (l.document_scope_id, l.document_brain_id, l.document_id)
            WHERE (l.scope_id, l.brain_id, l.evidence_id, l.revision)
              = (source_scope, item->>'brain', item#>>'{ref,evidenceId}', (item#>>'{ref,revision}')::bigint))))
    )
    SELECT COALESCE(jsonb_agg(jsonb_build_array(
        encode(sha256(convert_to(to_jsonb(c.g)::text, 'UTF8')), 'hex'),
        encode(sha256(convert_to(to_jsonb(c.e)::text, 'UTF8')), 'hex'), c.live)
        ORDER BY (c.g).grant_id, (c.g).revision), '[]'::jsonb),
      count(*) FILTER (WHERE c.live), min((c.g).expires_at) FILTER (WHERE c.live)
      INTO grant_facts, live_grants, grant_until FROM candidate c;
    IF row_hash IS NULL OR binding IS NULL OR linked < 1 OR matched <> linked OR source_fresh IS NULL OR live_grants < 1 THEN
      complete := false;
    END IF;
    fresh := least(fresh, source_fresh, grant_until);
    facts := facts || jsonb_build_array(jsonb_build_object('source', item, 'artifact', row_hash, 'links', links,
      'binding', binding, 'grants', grant_facts));
  END LOOP;
  SELECT encode(sha256(convert_to(to_jsonb(m)::text, 'UTF8')), 'hex') INTO verifier_member FROM v2.memberships m
    WHERE (m.scope_id, m.actor_id, m.principal_id) = (verifier_scope, verifier_actor, verifier_principal) AND m.active;
  IF verifier_member IS NULL THEN complete := false; END IF;
  facts := facts || jsonb_build_array(jsonb_build_object('verifierMembership', verifier_member));
  IF jsonb_array_length(facts) < 2 OR fresh IS NULL THEN complete := false; END IF;
  RETURN jsonb_build_object('complete', complete, 'digest', v2.g5_canonical_digest(facts),
    'freshUntil', CASE WHEN fresh IS NULL THEN NULL ELSE v2.delegation_iso(fresh) END,
    'sources', jsonb_array_length(facts) - 1);
END $$;
REVOKE ALL ON FUNCTION v2.critique_evidence_fence(text, text, text, text, text, text, text) FROM PUBLIC;

-- Subjects and keys a verifier must be independent of: enrolled builder/issuer roles of any envelope revision.
CREATE FUNCTION v2.critique_envelope_roles() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE(jsonb_agg(DISTINCT jsonb_build_object('subject', r->'subject', 'keyDigest', r->>'keyDigest')), '[]'::jsonb)
  FROM v2.delegation_envelopes e CROSS JOIN LATERAL jsonb_array_elements(e.claims->'roles') r
  WHERE e.environment_id = v2.delegation_environment()
$$;
REVOKE ALL ON FUNCTION v2.critique_envelope_roles() FROM PUBLIC;

-- The verifier's view of one ticket: ticket, head, live plan, owner, gate, its own membership and pin, and the fence.
CREATE FUNCTION v2.critique_attestation_context(goal_scope text, goal_key text, review_key uuid) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  pin v2.critique_verifier_pins;
  ticket jsonb;
  consumed boolean;
  head v2.goal_heads;
  plan_body jsonb;
  plan_hash text;
  goal v2.goals;
  member_epoch bigint;
  dep v2.deployment;
BEGIN
  SELECT * INTO pin FROM v2.critique_verifier_session();
  IF NOT FOUND OR NOT v2.critique_verifier_ticket_reads(goal_scope) THEN
    RAISE EXCEPTION 'critique_verifier_denied' USING ERRCODE = '42501';
  END IF;
  -- Bound to this exact open ticket before anything else of the Goal is read.
  IF review_key IS NULL OR NOT v2.critique_open_ticket(goal_scope, goal_key, review_key) THEN
    RAISE EXCEPTION 'critique_ticket_unavailable' USING ERRCODE = '42501';
  END IF;
  SELECT r.body, false INTO ticket, consumed FROM v2.owner_reviews r
    WHERE (r.scope_id, r.goal_id, r.review_id) = (goal_scope, goal_key, review_key);
  SELECT * INTO head FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (goal_scope, goal_key);
  SELECT p.body, p.digest INTO plan_body, plan_hash FROM v2.plan_versions p
    WHERE (p.scope_id, p.goal_id, p.plan_id) = (goal_scope, goal_key, head.plan_id);
  SELECT * INTO goal FROM v2.goals g WHERE (g.scope_id, g.goal_id) = (goal_scope, goal_key);
  SELECT m.epoch INTO member_epoch FROM v2.memberships m
    WHERE (m.scope_id, m.actor_id, m.principal_id) = (pin.scope_id, pin.actor_id, pin.principal_id) AND m.active;
  SELECT * INTO dep FROM v2.deployment d WHERE d.singleton;
  RETURN jsonb_build_object(
    'now', v2.delegation_iso(clock_timestamp()),
    'environmentId', dep.environment_id, 'policyDigest', dep.policy_digest,
    -- Callback tokens stay with the Owner: the verifier gets the ticket digest and the fields it signs.
    'ticketDigest', v2.g5_canonical_digest(ticket), 'consumed', consumed,
    'ticket', jsonb_build_object('reviewId', ticket->'reviewId', 'owner', ticket->'owner', 'sessionId', ticket->'sessionId',
      'telegram', ticket->'telegram', 'commandRevision', ticket->'commandRevision', 'expiresAt', ticket->'expiresAt',
      'plan', ticket->'plan'),
    'head', CASE WHEN head.goal_id IS NULL THEN NULL ELSE jsonb_build_object('planId', head.plan_id, 'revision', head.revision,
      'scopeEpoch', head.scope_epoch) END,
    'plan', plan_body, 'planDigest', plan_hash,
    'owner', CASE WHEN goal.goal_id IS NULL THEN NULL ELSE jsonb_build_object('actorId', goal.owner_actor, 'principalId', goal.owner_id) END,
    'gateOpen', (SELECT r.is_open FROM v2.recovery_gate r WHERE r.singleton),
    'killEpoch', (SELECT k.epoch FROM v2.delegation_kill_fence k WHERE k.singleton),
    'pin', jsonb_build_object('pinId', pin.pin_id, 'keyDigest', pin.key_digest, 'epoch', pin.epoch),
    'membershipEpoch', member_epoch,
    'roles', v2.critique_envelope_roles(),
    'fence', CASE WHEN plan_hash IS NULL THEN NULL ELSE v2.critique_evidence_fence(goal_scope, goal_key, head.plan_id, plan_hash,
      pin.actor_id, pin.principal_id, pin.scope_id) END);
END $$;
REVOKE ALL ON FUNCTION v2.critique_attestation_context(text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.critique_attestation_context(text, text, uuid) TO v2_app;

-- Every binding PostgreSQL can recheck itself, against current rows and its own clock. NULL when all hold.
CREATE FUNCTION v2.critique_attestation_problem(goal_scope text, goal_key text, review_key uuid, signed_claims jsonb,
  pin v2.critique_verifier_pins) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  head v2.goal_heads;
  plan_hash text;
  fence jsonb;
  ticket jsonb;
  goal v2.goals;
  now_at timestamptz := clock_timestamp();
BEGIN
  IF pin.pin_id IS NULL OR pin.revoked_at IS NOT NULL OR pin.epoch <> (signed_claims#>>'{verifier,pinEpoch}')::bigint
      OR pin.key_digest <> signed_claims#>>'{verifier,keyDigest}' OR pin.pin_id <> signed_claims#>>'{verifier,pinId}'
      OR (pin.actor_id, pin.principal_id, pin.scope_id) IS DISTINCT FROM
        (signed_claims#>>'{verifier,subject,actorId}', signed_claims#>>'{verifier,subject,principalId}', v2.json_scope(signed_claims#>'{verifier,scope}')) THEN
    RETURN 'pin';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton AND d.environment_id = signed_claims->>'environmentId'
      AND d.policy_digest = signed_claims->>'policyDigest') THEN
    RETURN 'policy';
  END IF;
  IF (signed_claims#>>'{goal,goalId}', v2.json_scope(signed_claims#>'{goal,scope}'), signed_claims#>>'{ticket,reviewId}')
      IS DISTINCT FROM (goal_key, goal_scope, review_key::text) THEN
    RETURN 'binding';
  END IF;
  IF (signed_claims->>'expiresAt')::timestamptz <= now_at OR (signed_claims->>'issuedAt')::timestamptz > now_at + interval '5 seconds'
      OR (signed_claims->>'expiresAt')::timestamptz > (signed_claims->>'issuedAt')::timestamptz + interval '5 minutes' THEN
    RETURN 'expired';
  END IF;
  IF NOT COALESCE((SELECT r.is_open FROM v2.recovery_gate r WHERE r.singleton), false)
      OR (SELECT k.epoch FROM v2.delegation_kill_fence k WHERE k.singleton) IS DISTINCT FROM (signed_claims#>>'{gate,killEpoch}')::bigint THEN
    RETURN 'killed';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (pin.scope_id, pin.actor_id, pin.principal_id)
      AND m.active AND m.role = 'service' AND m.epoch = (signed_claims#>>'{verifier,membershipEpoch}')::bigint) THEN
    RETURN 'membership';
  END IF;
  IF NOT v2.live_grant(v2.json_scope(signed_claims#>'{verifier,grant,resourceScope}'), signed_claims#>>'{verifier,grant,ref,grantId}',
      (signed_claims#>>'{verifier,grant,ref,revision}')::bigint, (signed_claims#>>'{verifier,grant,ref,revokeEpoch}')::bigint,
      pin.actor_id, pin.principal_id, pin.scope_id, 'brain', signed_claims#>>'{verifier,grant,brainId}', 'export', 'verify') THEN
    RETURN 'grant';
  END IF;
  SELECT * INTO goal FROM v2.goals g WHERE (g.scope_id, g.goal_id) = (goal_scope, goal_key);
  IF goal.goal_id IS NULL OR (goal.owner_actor, goal.owner_id) IS DISTINCT FROM
      (signed_claims#>>'{owner,actorId}', signed_claims#>>'{owner,principalId}')
      OR pin.actor_id IN (goal.owner_actor) OR pin.principal_id IN (goal.owner_id)
      OR EXISTS (SELECT 1 FROM jsonb_array_elements(v2.critique_envelope_roles()) r
        WHERE r->>'keyDigest' = pin.key_digest OR r#>>'{subject,actorId}' = pin.actor_id
          OR r#>>'{subject,principalId}' = pin.principal_id) THEN
    RETURN 'independence';
  END IF;
  SELECT r.body INTO ticket FROM v2.owner_reviews r WHERE (r.scope_id, r.goal_id, r.review_id) = (goal_scope, goal_key, review_key);
  IF ticket IS NULL OR v2.g5_canonical_digest(ticket) <> signed_claims#>>'{ticket,digest}'
      OR EXISTS (SELECT 1 FROM v2.owner_review_responses s WHERE (s.scope_id, s.goal_id, s.review_id) = (goal_scope, goal_key, review_key))
      OR (ticket->>'expiresAt')::timestamptz <= now_at THEN
    RETURN 'ticket';
  END IF;
  SELECT * INTO head FROM v2.goal_heads h WHERE (h.scope_id, h.goal_id) = (goal_scope, goal_key);
  SELECT p.digest INTO plan_hash FROM v2.plan_versions p WHERE (p.scope_id, p.goal_id, p.plan_id) = (goal_scope, goal_key, head.plan_id);
  IF head.plan_id IS DISTINCT FROM signed_claims#>>'{plan,planId}' OR plan_hash IS DISTINCT FROM signed_claims#>>'{plan,digest}'
      OR ticket#>>'{plan,path,planId}' IS DISTINCT FROM head.plan_id OR ticket#>>'{plan,digest}' IS DISTINCT FROM plan_hash THEN
    RETURN 'plan';
  END IF;
  fence := v2.critique_evidence_fence(goal_scope, goal_key, head.plan_id, plan_hash, pin.actor_id, pin.principal_id, pin.scope_id);
  IF fence->>'complete' IS DISTINCT FROM 'true' OR fence->>'digest' IS DISTINCT FROM signed_claims#>>'{evidence,fenceDigest}'
      OR (fence->>'freshUntil')::timestamptz < (signed_claims->>'expiresAt')::timestamptz THEN
    RETURN 'evidence';
  END IF;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION v2.critique_attestation_problem(text, text, uuid, jsonb, v2.critique_verifier_pins) FROM PUBLIC;

-- The verifier records a signed attestation for a ticket it may read. Node has verified the signature.
CREATE FUNCTION v2.record_critique_attestation(signed_claims jsonb, proof jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  pin v2.critique_verifier_pins;
  goal_scope text := v2.json_scope(signed_claims#>'{goal,scope}');
  goal_key text := signed_claims#>>'{goal,goalId}';
  review_key uuid := (signed_claims#>>'{ticket,reviewId}')::uuid;
  problem text;
  claims_digest text := v2.g5_canonical_digest(signed_claims);
  saved v2.critique_attestations;
BEGIN
  SELECT * INTO pin FROM v2.critique_verifier_session();
  IF NOT FOUND OR NOT v2.critique_attestation_reads(goal_scope, goal_key) THEN
    RAISE EXCEPTION 'critique_verifier_denied' USING ERRCODE = '42501';
  END IF;
  -- Held to commit: a concurrent revoke waits for this record, then the record is checked against the revoked epoch.
  SELECT * INTO pin FROM v2.critique_verifier_pins p WHERE (p.environment_id, p.pin_id) = (pin.environment_id, pin.pin_id) FOR SHARE;
  IF NOT FOUND OR pin.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'critique_verifier_denied' USING ERRCODE = '42501';
  END IF;
  IF jsonb_typeof(proof) IS DISTINCT FROM 'object'
      OR (SELECT array_agg(k ORDER BY k COLLATE "C") FROM jsonb_object_keys(proof) k) IS DISTINCT FROM ARRAY['signature', 'spki']
      OR proof->>'signature' !~ '^[A-Za-z0-9_-]{85}[AQgw]$'
      OR encode(sha256(v2.delegation_spki(proof->>'spki')), 'hex') IS DISTINCT FROM pin.key_digest
      OR signed_claims->>'kind' IS DISTINCT FROM 'critique-attestation' OR signed_claims->>'decision' IS DISTINCT FROM 'approve'
      OR signed_claims#>>'{verifier,purpose}' IS DISTINCT FROM 'critique-verify' THEN
    RAISE EXCEPTION 'critique_attestation_proof' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR SHARE;
  SELECT * INTO saved FROM v2.critique_attestations a
    WHERE a.environment_id = signed_claims->>'environmentId' AND a.attestation_id = signed_claims->>'attestationId';
  IF FOUND THEN
    IF saved.digest <> claims_digest THEN RAISE EXCEPTION 'critique_attestation_conflict' USING ERRCODE = '23505'; END IF;
    RETURN jsonb_build_object('attestationId', saved.attestation_id, 'digest', saved.digest,
      'recordedAt', v2.delegation_iso(saved.recorded_at));
  END IF;
  problem := v2.critique_attestation_problem(goal_scope, goal_key, review_key, signed_claims, pin);
  IF problem IS NOT NULL THEN
    RAISE EXCEPTION 'critique_attestation_%', problem USING ERRCODE = '42501';
  END IF;
  INSERT INTO v2.critique_attestations (scope_id, goal_id, review_id, decision, attestation_id, environment_id, pin_id,
    pin_epoch, nonce, digest, claims, proof_spki, proof_signature, fence_digest, issued_at, expires_at, recorded_at)
  VALUES (goal_scope, goal_key, review_key, 'approve', signed_claims->>'attestationId', signed_claims->>'environmentId', pin.pin_id,
    pin.epoch, signed_claims->>'nonce', claims_digest, signed_claims, proof->>'spki', proof->>'signature', signed_claims#>>'{evidence,fenceDigest}',
    (signed_claims->>'issuedAt')::timestamptz, (signed_claims->>'expiresAt')::timestamptz, clock_timestamp())
  RETURNING * INTO saved;
  RETURN jsonb_build_object('attestationId', saved.attestation_id, 'digest', saved.digest,
    'recordedAt', v2.delegation_iso(saved.recorded_at));
END $$;
REVOKE ALL ON FUNCTION v2.record_critique_attestation(jsonb, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_critique_attestation(jsonb, jsonb) TO v2_app;

-- The Telegram Owner's decision transaction reads the newest open attestation of its ticket for Node to verify.
CREATE FUNCTION v2.critique_attestation_candidate(goal_scope text, goal_key text, review_key uuid) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object('claims', a.claims, 'proof', jsonb_build_object('spki', a.proof_spki, 'signature', a.proof_signature),
      'pin', jsonb_build_object('keyDigest', p.key_digest, 'epoch', p.epoch, 'revoked', p.revoked_at IS NOT NULL))
  FROM v2.critique_attestations a JOIN v2.critique_verifier_pins p USING (environment_id, pin_id)
  WHERE v2.setting('channel') = 'gogo_telegram' AND v2.critique_attestation_reads(goal_scope, goal_key)
    AND (a.scope_id, a.goal_id, a.review_id, a.decision) = (goal_scope, goal_key, review_key, 'approve')
    AND a.consumed_at IS NULL AND a.expires_at > clock_timestamp()
  ORDER BY a.recorded_at DESC, a.attestation_id DESC LIMIT 1
$$;
REVOKE ALL ON FUNCTION v2.critique_attestation_candidate(text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.critique_attestation_candidate(text, text, uuid) TO v2_app;

-- Consumes the attestation inside the approval transaction, after rechecking every SQL-visible binding. Returns
-- 'consumed' or the failed binding; any value other than 'consumed' leaves the row unconsumed and the caller denies.
CREATE FUNCTION v2.consume_critique_attestation(goal_scope text, goal_key text, review_key uuid, attestation_key text,
  command_key text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  saved v2.critique_attestations;
  pin v2.critique_verifier_pins;
  problem text;
BEGIN
  IF v2.setting('channel') IS DISTINCT FROM 'gogo_telegram' OR NOT v2.critique_attestation_reads(goal_scope, goal_key)
      OR command_key !~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' THEN
    RAISE EXCEPTION 'critique_attestation_denied' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR SHARE;
  SELECT * INTO saved FROM v2.critique_attestations a
    WHERE (a.scope_id, a.goal_id, a.review_id, a.decision, a.attestation_id) = (goal_scope, goal_key, review_key, 'approve', attestation_key)
    FOR UPDATE;
  IF NOT FOUND OR saved.consumed_at IS NOT NULL THEN RETURN 'unavailable'; END IF;
  -- FOR SHARE to the end of the approval transaction: a revoke (UPDATE of this row) either committed before, so its
  -- epoch fails below, or waits until the approval has committed. Never the other way round.
  SELECT * INTO pin FROM v2.critique_verifier_pins p WHERE (p.environment_id, p.pin_id) = (saved.environment_id, saved.pin_id)
    FOR SHARE;
  IF NOT FOUND OR pin.revoked_at IS NOT NULL OR saved.digest <> v2.g5_canonical_digest(saved.claims)
      OR pin.epoch <> saved.pin_epoch THEN RETURN 'pin'; END IF;
  problem := v2.critique_attestation_problem(goal_scope, goal_key, review_key, saved.claims, pin);
  IF problem IS NOT NULL THEN RETURN problem; END IF;
  UPDATE v2.critique_attestations SET consumed_command_id = command_key, consumed_at = clock_timestamp()
    WHERE (scope_id, goal_id, review_id, decision, attestation_id) = (goal_scope, goal_key, review_key, 'approve', attestation_key);
  RETURN 'consumed';
END $$;
REVOKE ALL ON FUNCTION v2.consume_critique_attestation(text, text, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.consume_critique_attestation(text, text, uuid, text, text) TO v2_app;

-- The enroll entry reads the Owner and worker key pins itself. Only a provision session reaches these policies, and
-- v2_provision already reads both pins directly.
CREATE POLICY critique_pin_enroll_read ON v2.g5_owner_key_pin FOR SELECT TO v2_owner
  USING (pg_has_role(session_user, 'v2_provision', 'MEMBER'));
CREATE POLICY critique_pin_enroll_read ON v2.g5_worker_key_pin FOR SELECT TO v2_owner
  USING (pg_has_role(session_user, 'v2_provision', 'MEMBER'));

-- New worker and verifier pins claim the same unique key namespace. The index also
-- arbitrates across concurrent transactions with different snapshots. Enrollment
-- checks worker pins that predate this migration separately.
CREATE TABLE v2.critique_commissioned_keys (
  key_digest v2.digest PRIMARY KEY,
  key_role text NOT NULL CHECK (key_role IN ('worker', 'verifier'))
);
REVOKE ALL ON v2.critique_commissioned_keys FROM PUBLIC;
ALTER TABLE v2.critique_commissioned_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.critique_commissioned_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY critique_key_definer ON v2.critique_commissioned_keys TO v2_owner
  USING (true) WITH CHECK (true);

CREATE FUNCTION v2.critique_claim_key() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  fingerprint text;
BEGIN
  IF TG_ARGV[0] = 'worker' THEN fingerprint := NEW.spki_digest;
  ELSE fingerprint := NEW.key_digest;
  END IF;
  INSERT INTO v2.critique_commissioned_keys AS k VALUES (fingerprint, TG_ARGV[0])
    ON CONFLICT (key_digest) DO UPDATE SET key_role = EXCLUDED.key_role
    WHERE k.key_role = EXCLUDED.key_role;
  IF NOT FOUND THEN RAISE EXCEPTION 'critique_pin_not_independent' USING ERRCODE = '42501'; END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION v2.critique_claim_key() FROM PUBLIC;
CREATE TRIGGER critique_worker_claim AFTER INSERT OR UPDATE OF spki_digest ON v2.g5_worker_key_pin
  FOR EACH ROW EXECUTE FUNCTION v2.critique_claim_key('worker');
CREATE TRIGGER critique_verifier_claim AFTER INSERT OR UPDATE OF key_digest ON v2.critique_verifier_pins
  FOR EACH ROW EXECUTE FUNCTION v2.critique_claim_key('verifier');

-- Commissioning (Owner-verified fingerprint, provision login) enrolls a verifier pin for an active service member whose
-- key is none of the Owner, worker or envelope role pins and whose subject is no envelope builder or issuer.
CREATE FUNCTION v2.enroll_critique_verifier_pin(pin_key text, member_scope text, actor text, principal text, key_hash text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  environment text := v2.delegation_environment();
  saved v2.critique_verifier_pins;
BEGIN
  IF environment IS NULL OR key_hash !~ '^[0-9a-f]{64}$'
      OR NOT EXISTS (SELECT 1 FROM v2.memberships m WHERE (m.scope_id, m.actor_id, m.principal_id) = (member_scope, actor, principal)
        AND m.active AND m.role = 'service')
      OR EXISTS (SELECT 1 FROM v2.g5_owner_key_pin o WHERE o.spki_digest = key_hash)
      OR EXISTS (SELECT 1 FROM v2.g5_worker_key_pin w WHERE w.spki_digest = key_hash)
      OR EXISTS (SELECT 1 FROM jsonb_array_elements(v2.critique_envelope_roles()) r
        WHERE r->>'keyDigest' = key_hash OR r#>>'{subject,actorId}' = actor OR r#>>'{subject,principalId}' = principal) THEN
    RAISE EXCEPTION 'critique_pin_not_independent' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO saved FROM v2.critique_verifier_pins p WHERE (p.environment_id, p.pin_id) = (environment, pin_key);
  IF FOUND THEN
    IF (saved.scope_id, saved.actor_id, saved.principal_id, saved.key_digest) IS DISTINCT FROM (member_scope, actor, principal, key_hash)
        OR saved.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'critique_pin_conflict' USING ERRCODE = '23505';
    END IF;
  ELSE
    INSERT INTO v2.critique_verifier_pins (environment_id, pin_id, scope_id, actor_id, principal_id, purpose, key_digest, epoch, enrolled_at)
    VALUES (environment, pin_key, member_scope, actor, principal, 'critique-verify', key_hash, 1, clock_timestamp())
    RETURNING * INTO saved;
  END IF;
  RETURN jsonb_build_object('pinId', saved.pin_id, 'keyDigest', saved.key_digest, 'epoch', saved.epoch,
    'enrolledAt', v2.delegation_iso(saved.enrolled_at));
END $$;
REVOKE ALL ON FUNCTION v2.enroll_critique_verifier_pin(text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.enroll_critique_verifier_pin(text, text, text, text, text) TO v2_provision;

-- Revocation only removes authority, so the provision and control logins may both reach it. Every open attestation
-- of the pin fails its pin epoch check from this commit on.
CREATE FUNCTION v2.revoke_critique_verifier_pin(pin_key text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  saved v2.critique_verifier_pins;
BEGIN
  UPDATE v2.critique_verifier_pins SET revoked_at = clock_timestamp(), epoch = epoch + 1
    WHERE (environment_id, pin_id) = (v2.delegation_environment(), pin_key) AND revoked_at IS NULL
    RETURNING * INTO saved;
  IF NOT FOUND THEN RAISE EXCEPTION 'critique_pin_unavailable' USING ERRCODE = '42501'; END IF;
  RETURN jsonb_build_object('pinId', saved.pin_id, 'epoch', saved.epoch, 'revokedAt', v2.delegation_iso(saved.revoked_at));
END $$;
REVOKE ALL ON FUNCTION v2.revoke_critique_verifier_pin(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.revoke_critique_verifier_pin(text) TO v2_provision, v2_runtime_admin;
