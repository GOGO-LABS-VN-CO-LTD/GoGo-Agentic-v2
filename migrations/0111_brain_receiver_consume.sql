-- #576 B1 / ADR 0006 option (a). Durable reservation R at the receiver, single-use admission A spent by the
-- backend gate, and the execution receipt E. Inherits the 0037 claim and its lock order: gate (FOR SHARE on the
-- recovery gate, ordered with every revoke that advances the journal head), then the Brain/principal/turn keys of
-- the issuance, then a re-read of the current binding. No query, handle, bearer, token or response is stored.
GRANT CREATE ON SCHEMA v2 TO v2_brain_issuance_definer;

ALTER TABLE v2.brain_read_service_logins DROP CONSTRAINT brain_read_service_logins_entry_role_check;
ALTER TABLE v2.brain_read_service_logins ADD CONSTRAINT brain_read_service_logins_entry_role_check
  CHECK (entry_role IN ('v2_brain_broker','v2_brain_ingress','v2_brain_receiver','v2_brain_gate'));
GRANT USAGE ON SCHEMA v2 TO v2_brain_receiver, v2_brain_gate;

-- Every definer-side lookup policy (tickets, inventory, denials, revocations) keys on this environment. The two new
-- service logins resolve exactly like the broker and ingress logins: provisioned row, sole role membership.
CREATE OR REPLACE FUNCTION v2.brain_issuance_environment() RETURNS v2.id
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE(v2.brain_issuance_service_environment('v2_brain_broker'),
    v2.brain_issuance_service_environment('v2_brain_ingress'),
    v2.brain_issuance_service_environment('v2_brain_receiver'),
    v2.brain_issuance_service_environment('v2_brain_gate'),
    (SELECT wrk.environment_id FROM v2.brain_read_worker_logins wrk WHERE wrk.login_name = session_user))
$$;

ALTER TABLE v2.brain_forward_claims ADD CONSTRAINT brain_forward_claims_issuance_key UNIQUE (claim_id, issuance_id);

CREATE TABLE v2.brain_receiver_reservations (
  reservation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  claim_id uuid NOT NULL,
  issuance_id uuid NOT NULL UNIQUE REFERENCES v2.brain_jwt_issuances(issuance_id),
  dispatch_id v2.id NOT NULL UNIQUE,
  receiver_login name NOT NULL,
  ingress_peer text NOT NULL CHECK (char_length(ingress_peer) BETWEEN 1 AND 512),
  token_peer_digest v2.digest NOT NULL,
  request_digest v2.digest NOT NULL,
  scope_binding_digest v2.digest NOT NULL,
  scope_epoch v2.counter NOT NULL,
  grant_epoch v2.counter NOT NULL,
  grant_revision v2.counter NOT NULL,
  credential_epoch v2.counter NOT NULL,
  registry_incarnation v2.counter NOT NULL CHECK (registry_incarnation > 0),
  deadline timestamptz NOT NULL,
  token_expires_at timestamptz NOT NULL CHECK (token_expires_at <= deadline),
  jti_digest v2.digest NOT NULL UNIQUE,
  reserve_xid xid8 NOT NULL UNIQUE,
  reserved_at timestamptz NOT NULL CHECK (reserved_at < token_expires_at),
  -- The journal head R proved. A (spend) re-proves it under the gate lock, so any denial applied after R refuses A.
  proof_watermark v2.counter NOT NULL,
  proof_head_hash v2.digest NOT NULL,
  proof_inventory_digest v2.digest NOT NULL,
  UNIQUE (claim_id),
  UNIQUE (reservation_id, jti_digest),
  FOREIGN KEY (claim_id, issuance_id) REFERENCES v2.brain_forward_claims(claim_id, issuance_id)
);
ALTER TABLE v2.brain_receiver_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_receiver_reservations FORCE ROW LEVEL SECURITY;

-- A spent row is a burned token. Only a witness sampled after the spend commit can promote it to `admitted`.
CREATE TABLE v2.brain_admission_spends (
  reservation_id uuid PRIMARY KEY,
  jti_digest v2.digest NOT NULL UNIQUE,
  gate_login name NOT NULL,
  token_peer_digest v2.digest NOT NULL,
  request_digest v2.digest NOT NULL,
  spend_sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
  spend_xid xid8 NOT NULL UNIQUE,
  spent_at timestamptz NOT NULL,
  outcome text NOT NULL DEFAULT 'unknown' CHECK (outcome IN ('unknown','admitted','late')),
  witnessed_upper timestamptz,
  CHECK ((outcome = 'unknown') = (witnessed_upper IS NULL)),
  FOREIGN KEY (reservation_id, jti_digest) REFERENCES v2.brain_receiver_reservations(reservation_id, jti_digest)
);
ALTER TABLE v2.brain_admission_spends ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_admission_spends FORCE ROW LEVEL SECURITY;

-- C is persisted before the protected read. `executed_upper` is sampled after the read started (upper bound of E).
CREATE TABLE v2.brain_execution_receipts (
  reservation_id uuid PRIMARY KEY REFERENCES v2.brain_admission_spends(reservation_id),
  search_mode text NOT NULL CHECK (search_mode IN ('CHUNKS','CHUNKS_LEXICAL')),
  check_xid xid8 NOT NULL UNIQUE,
  checked_at timestamptz NOT NULL,
  outcome text NOT NULL DEFAULT 'checked' CHECK (outcome IN ('checked','timely','late')),
  backend_operation text CHECK (backend_operation ~ '^[a-z][a-z0-9_.:]{0,127}$'),
  result_digest v2.digest,
  executed_upper timestamptz,
  CHECK ((outcome = 'checked') = (executed_upper IS NULL AND result_digest IS NULL AND backend_operation IS NULL))
);
ALTER TABLE v2.brain_execution_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.brain_execution_receipts FORCE ROW LEVEL SECURITY;

CREATE POLICY brain_receiver_reservation_lookup ON v2.brain_receiver_reservations
  FOR SELECT TO v2_brain_issuance_definer USING (EXISTS (
    SELECT 1 FROM v2.brain_forward_claims f WHERE f.claim_id = brain_receiver_reservations.claim_id));
CREATE POLICY brain_receiver_reservation_append ON v2.brain_receiver_reservations
  FOR INSERT TO v2_brain_issuance_definer WITH CHECK (
    v2.brain_issuance_service_environment('v2_brain_receiver') IS NOT NULL
    AND receiver_login = session_user AND reserve_xid = pg_current_xact_id());
CREATE POLICY brain_admission_spend_lookup ON v2.brain_admission_spends
  FOR SELECT TO v2_brain_issuance_definer USING (EXISTS (
    SELECT 1 FROM v2.brain_receiver_reservations r WHERE r.reservation_id = brain_admission_spends.reservation_id));
CREATE POLICY brain_admission_spend_append ON v2.brain_admission_spends
  FOR INSERT TO v2_brain_issuance_definer WITH CHECK (
    v2.brain_issuance_service_environment('v2_brain_gate') IS NOT NULL
    AND gate_login = session_user AND spend_xid = pg_current_xact_id() AND outcome = 'unknown');
CREATE POLICY brain_admission_spend_witness ON v2.brain_admission_spends
  FOR UPDATE TO v2_brain_issuance_definer USING (outcome = 'unknown' AND gate_login = session_user)
  WITH CHECK (outcome IN ('admitted','late') AND gate_login = session_user);
CREATE POLICY brain_execution_receipt_lookup ON v2.brain_execution_receipts
  FOR SELECT TO v2_brain_issuance_definer USING (EXISTS (
    SELECT 1 FROM v2.brain_admission_spends s WHERE s.reservation_id = brain_execution_receipts.reservation_id));
CREATE POLICY brain_execution_receipt_append ON v2.brain_execution_receipts
  FOR INSERT TO v2_brain_issuance_definer WITH CHECK (
    v2.brain_issuance_service_environment('v2_brain_gate') IS NOT NULL
    AND check_xid = pg_current_xact_id() AND outcome = 'checked');
CREATE POLICY brain_execution_receipt_finish ON v2.brain_execution_receipts
  FOR UPDATE TO v2_brain_issuance_definer USING (outcome = 'checked')
  WITH CHECK (outcome IN ('timely','late') AND v2.brain_issuance_service_environment('v2_brain_gate') IS NOT NULL);
GRANT SELECT, INSERT ON v2.brain_receiver_reservations TO v2_brain_issuance_definer;
GRANT SELECT, INSERT ON v2.brain_admission_spends TO v2_brain_issuance_definer;
GRANT UPDATE (outcome, witnessed_upper) ON v2.brain_admission_spends TO v2_brain_issuance_definer;
GRANT SELECT, INSERT ON v2.brain_execution_receipts TO v2_brain_issuance_definer;
GRANT UPDATE (outcome, backend_operation, result_digest, executed_upper) ON v2.brain_execution_receipts
  TO v2_brain_issuance_definer;

-- Locks the gate, then the keys of the issuance behind `reservation`, and returns the re-read ticket.
CREATE FUNCTION v2.brain_reservation_ticket(reservation uuid) RETURNS v2.brain_read_tickets
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT t.* FROM v2.brain_receiver_reservations r JOIN v2.brain_jwt_issuances j USING (issuance_id)
    JOIN v2.brain_ticket_consumptions c USING (consume_id) JOIN v2.brain_read_tickets t USING (ticket_id)
  WHERE r.reservation_id = reservation
$$;
ALTER FUNCTION v2.brain_reservation_ticket(uuid) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_reservation_ticket(uuid) FROM PUBLIC;

-- Scope binding covered by the admission token. Stable field order; the receiver recomputes it from the claims.
CREATE FUNCTION v2.brain_admission_scope_digest(t v2.brain_read_tickets) RETURNS v2.digest
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT encode(sha256(convert_to(concat_ws(E'\n', 'gogo.brain.admission-scope.v1', t.environment_id, t.caller_scope_id,
    t.brain_scope_id, t.brain_id, t.dataset_id::text, 'search', t.actor_id, t.principal_id, t.role,
    t.scope_epoch::text, t.grant_id, t.grant_revision::text, t.grant_epoch::text, t.credential_epoch::text,
    t.registry_incarnation::text, t.search_mode, t.top_k::text), 'UTF8')), 'hex')::v2.digest
$$;
ALTER FUNCTION v2.brain_admission_scope_digest(v2.brain_read_tickets) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_admission_scope_digest(v2.brain_read_tickets) FROM PUBLIC;

-- Ingress lock that also returns the registry incarnation carried by the receiver frame.
CREATE FUNCTION v2.lock_brain_forward_v2(claim_id uuid, dispatch_nonce_digest v2.digest,
  request_binding v2.brain_forward_request) RETURNS TABLE (expires_at timestamptz, registry_incarnation bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  expiry timestamptz := v2.lock_brain_forward(lock_brain_forward_v2.claim_id, lock_brain_forward_v2.dispatch_nonce_digest,
    request_binding);
BEGIN
  IF expiry IS NULL THEN RETURN; END IF;
  RETURN QUERY SELECT expiry, t.registry_incarnation::bigint FROM v2.brain_forward_claims f
    JOIN v2.brain_jwt_issuances j USING (issuance_id) JOIN v2.brain_ticket_consumptions c USING (consume_id)
    JOIN v2.brain_read_tickets t USING (ticket_id) WHERE f.claim_id = lock_brain_forward_v2.claim_id;
END
$$;
ALTER FUNCTION v2.lock_brain_forward_v2(uuid,v2.digest,v2.brain_forward_request) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.lock_brain_forward_v2(uuid,v2.digest,v2.brain_forward_request) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_brain_forward_v2(uuid,v2.digest,v2.brain_forward_request) TO v2_brain_ingress;

-- R. Only the receiver login. The receiver passes what it derived from the frame bytes and the pinned origin; the
-- HTTP binding is rebuilt here from the ticket so it must hash to the claim's binding digest. No row on any denial;
-- BR001 only after every binding check passed.
CREATE FUNCTION v2.reserve_brain_receiver(handle_digest v2.digest, claim uuid, dispatch v2.id, ingress_peer text,
  token_peer_digest v2.digest, request_digest v2.digest, proof v2.brain_read_head, origin text, jwt_fingerprint v2.digest,
  dataset uuid, query_digest v2.digest, search_mode text, top_k integer, deadline_ms bigint, incarnation_seen bigint,
  jti_digest v2.digest)
RETURNS TABLE (reservation_id uuid, deadline timestamptz, token_expires_at timestamptz, scope_binding_digest v2.digest,
  environment_id v2.id, caller_scope_id text, brain_scope_id text, brain_id v2.id, dataset_id uuid, actor_id v2.id,
  principal_id v2.id, role text, scope_epoch bigint, grant_id v2.id, grant_revision bigint, grant_epoch bigint,
  credential_epoch bigint, registry_incarnation bigint, search_mode_bound text, top_k_bound integer, endpoint_id v2.id)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  t v2.brain_read_tickets%ROWTYPE;
  j v2.brain_jwt_issuances%ROWTYPE;
  f v2.brain_forward_claims%ROWTYPE;
  req v2.brain_forward_request;
  incarnation bigint;
  environment v2.id := v2.brain_issuance_service_environment('v2_brain_receiver');
  limit_at timestamptz;
  expiry timestamptz;
  key uuid;
BEGIN
  IF environment IS NULL THEN RETURN; END IF;
  incarnation := v2.brain_issuance_lock_gate(proof);
  IF incarnation IS NULL THEN RETURN; END IF;
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    JOIN v2.brain_jwt_issuances y USING (consume_id) WHERE y.handle_digest = reserve_brain_receiver.handle_digest;
  IF NOT FOUND THEN RETURN; END IF;
  -- Waits here while the ingress GID that armed this dispatch still holds the keys.
  PERFORM v2.brain_issuance_lock_keys(v2.brain_ticket_invocation(t),t.principal_id);
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    JOIN v2.brain_jwt_issuances y USING (consume_id) WHERE y.handle_digest = reserve_brain_receiver.handle_digest;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT y.* INTO j FROM v2.brain_jwt_issuances y WHERE y.handle_digest = reserve_brain_receiver.handle_digest;
  SELECT x.* INTO f FROM v2.brain_forward_claims x WHERE x.issuance_id = j.issuance_id;
  IF NOT FOUND THEN RETURN; END IF;
  req := ROW(proof, dispatch, t.invocation_digest_v1, t.correlation_id, reserve_brain_receiver.jwt_fingerprint,
    reserve_brain_receiver.origin, 'POST', '/api/v1/search', dataset, reserve_brain_receiver.query_digest,
    reserve_brain_receiver.search_mode, reserve_brain_receiver.top_k, t.call_deadline)::v2.brain_forward_request;
  limit_at := least(j.expires_at, t.call_deadline);
  IF (f.claim_id = claim AND f.request_id = dispatch AND t.registry_incarnation = incarnation
      AND incarnation = incarnation_seen AND t.inventory_digest = proof.inventory_digest AND t.environment_id = environment
      AND f.request_binding_digest = v2.brain_forward_request_digest(req)
      AND floor(extract(epoch FROM limit_at) * 1000)::bigint = deadline_ms
      AND pg_xact_status(f.dispatch_xid) = 'committed') IS NOT TRUE THEN RETURN; END IF;
  IF v2.lock_brain_worker_binding(t.worker_login,t.environment_id,t.workload_id) IS NOT TRUE THEN RETURN; END IF;
  IF v2.brain_forward_request_matches(t,j,req) IS NOT TRUE THEN RETURN; END IF;
  expiry := date_trunc('second', limit_at);
  IF expiry <= clock_timestamp() THEN
    RAISE EXCEPTION 'brain_read_expired' USING ERRCODE = 'BR001';
  END IF;
  IF v2.brain_issuance_live(t,clock_timestamp()) IS NULL THEN RETURN; END IF;
  INSERT INTO v2.brain_receiver_reservations AS r (claim_id, issuance_id, dispatch_id, receiver_login, ingress_peer,
    token_peer_digest, request_digest, scope_binding_digest, scope_epoch, grant_epoch, grant_revision, credential_epoch,
    registry_incarnation, deadline, token_expires_at, jti_digest, reserve_xid, reserved_at, proof_watermark,
    proof_head_hash, proof_inventory_digest)
  VALUES (f.claim_id, j.issuance_id, dispatch, session_user, reserve_brain_receiver.ingress_peer,
    reserve_brain_receiver.token_peer_digest, reserve_brain_receiver.request_digest, v2.brain_admission_scope_digest(t),
    t.scope_epoch, t.grant_epoch, t.grant_revision, t.credential_epoch, t.registry_incarnation, limit_at, expiry,
    reserve_brain_receiver.jti_digest, pg_current_xact_id(), clock_timestamp(), proof.watermark, proof.head_hash,
    proof.inventory_digest)
  ON CONFLICT DO NOTHING RETURNING r.reservation_id INTO key;
  IF key IS NULL THEN RETURN; END IF;
  RETURN QUERY SELECT key, limit_at, expiry, v2.brain_admission_scope_digest(t), t.environment_id, t.caller_scope_id,
    t.brain_scope_id, t.brain_id, t.dataset_id, t.actor_id, t.principal_id, t.role, t.scope_epoch::bigint, t.grant_id,
    t.grant_revision::bigint, t.grant_epoch::bigint, t.credential_epoch::bigint, t.registry_incarnation::bigint,
    t.search_mode, t.top_k, t.endpoint_id;
END
$$;
ALTER FUNCTION v2.reserve_brain_receiver(v2.digest,uuid,v2.id,text,v2.digest,v2.digest,v2.brain_read_head,text,v2.digest,
  uuid,v2.digest,text,integer,bigint,bigint,v2.digest) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.reserve_brain_receiver(v2.digest,uuid,v2.id,text,v2.digest,v2.digest,v2.brain_read_head,text,v2.digest,
  uuid,v2.digest,text,integer,bigint,bigint,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.reserve_brain_receiver(v2.digest,uuid,v2.id,text,v2.digest,v2.digest,v2.brain_read_head,text,v2.digest,
  uuid,v2.digest,text,integer,bigint,bigint,v2.digest) TO v2_brain_receiver;

-- Post-commit mint window. Runs in a later transaction than R, so `clock_timestamp()` bounds the commit from above.
CREATE FUNCTION v2.brain_receiver_mint_window(reservation uuid, jti_digest v2.digest)
RETURNS TABLE (timely boolean, upper timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  expiry timestamptz;
  sample timestamptz;
BEGIN
  IF v2.brain_issuance_service_environment('v2_brain_receiver') IS NULL THEN RETURN; END IF;
  SELECT r.token_expires_at INTO expiry FROM v2.brain_receiver_reservations r
  WHERE r.reservation_id = reservation AND r.jti_digest = brain_receiver_mint_window.jti_digest
    AND r.receiver_login = session_user AND r.reserve_xid <> pg_current_xact_id()
    AND pg_xact_status(r.reserve_xid) = 'committed';
  IF NOT FOUND THEN RETURN; END IF;
  -- One sample serves as both the upper bound and the comparison.
  sample := clock_timestamp();
  RETURN QUERY SELECT sample < expiry, sample;
END
$$;
ALTER FUNCTION v2.brain_receiver_mint_window(uuid,v2.digest) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.brain_receiver_mint_window(uuid,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_receiver_mint_window(uuid,v2.digest) TO v2_brain_receiver;

-- A. Only the backend gate login, under the same gate/keys order as revoke. Returns a row only to the winner.
-- The gate holds no denial journal: it re-proves the head R proved, so a denial applied since R closes A.
-- `jwt_fingerprint` is the digest of the bearer the gate actually received; it must be the JWT the issuance behind R
-- verified, so a missing or different native credential never burns A under the original principal (F-01).
CREATE FUNCTION v2.spend_brain_admission(reservation uuid, jti_digest v2.digest, request_digest v2.digest,
  token_peer_digest v2.digest, scope_binding_digest v2.digest, search_mode text, top_k integer, dataset_id uuid,
  jwt_fingerprint v2.digest)
RETURNS TABLE (spend_sequence bigint, token_expires_at timestamptz, deadline timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  t v2.brain_read_tickets%ROWTYPE;
  r v2.brain_receiver_reservations%ROWTYPE;
  incarnation bigint;
  environment v2.id := v2.brain_issuance_service_environment('v2_brain_gate');
  sequence bigint;
  proof v2.brain_read_head;
  verified v2.digest;
BEGIN
  IF environment IS NULL THEN RETURN; END IF;
  -- Reservation rows are append-only; reading the proven head before the gate lock reads an immutable value.
  -- Three columns into the three fields of the composite variable (a ROW(...) would land whole in the first field).
  SELECT x.proof_watermark, x.proof_head_hash, x.proof_inventory_digest INTO proof
    FROM v2.brain_receiver_reservations x WHERE x.reservation_id = reservation;
  IF NOT FOUND THEN RETURN; END IF;
  incarnation := v2.brain_issuance_lock_gate(proof);
  IF incarnation IS NULL THEN RETURN; END IF;
  t := v2.brain_reservation_ticket(reservation);
  IF t.ticket_id IS NULL THEN RETURN; END IF;
  PERFORM v2.brain_issuance_lock_keys(v2.brain_ticket_invocation(t),t.principal_id);
  t := v2.brain_reservation_ticket(reservation);
  SELECT x.* INTO r FROM v2.brain_receiver_reservations x WHERE x.reservation_id = reservation;
  SELECT y.jwt_fingerprint INTO verified FROM v2.brain_jwt_issuances y WHERE y.issuance_id = r.issuance_id;
  IF t.ticket_id IS NULL OR (r.jti_digest = spend_brain_admission.jti_digest
      AND verified = spend_brain_admission.jwt_fingerprint
      AND r.request_digest = spend_brain_admission.request_digest
      AND r.token_peer_digest = spend_brain_admission.token_peer_digest
      AND r.scope_binding_digest = spend_brain_admission.scope_binding_digest
      AND r.scope_binding_digest = v2.brain_admission_scope_digest(t)
      AND t.registry_incarnation = incarnation AND r.registry_incarnation = incarnation
      AND t.inventory_digest = proof.inventory_digest AND t.environment_id = environment
      AND t.search_mode = spend_brain_admission.search_mode AND t.top_k = spend_brain_admission.top_k
      AND t.dataset_id = spend_brain_admission.dataset_id
      AND (r.scope_epoch, r.grant_epoch, r.grant_revision, r.credential_epoch)
        = (t.scope_epoch, t.grant_epoch, t.grant_revision, t.credential_epoch)
      AND pg_xact_status(r.reserve_xid) = 'committed') IS NOT TRUE THEN RETURN; END IF;
  IF v2.lock_brain_worker_binding(t.worker_login,t.environment_id,t.workload_id) IS NOT TRUE THEN RETURN; END IF;
  IF r.token_expires_at <= clock_timestamp() THEN RETURN; END IF;
  IF v2.brain_issuance_live(t,clock_timestamp()) IS NULL THEN RETURN; END IF;
  INSERT INTO v2.brain_admission_spends AS s (reservation_id, jti_digest, gate_login, token_peer_digest, request_digest,
    spend_xid, spent_at)
  VALUES (r.reservation_id, r.jti_digest, session_user, r.token_peer_digest, r.request_digest, pg_current_xact_id(),
    clock_timestamp())
  ON CONFLICT DO NOTHING RETURNING s.spend_sequence INTO sequence;
  IF sequence IS NULL THEN RETURN; END IF;
  RETURN QUERY SELECT sequence, r.token_expires_at, r.deadline;
END
$$;
ALTER FUNCTION v2.spend_brain_admission(uuid,v2.digest,v2.digest,v2.digest,v2.digest,text,integer,uuid,v2.digest)
  OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.spend_brain_admission(uuid,v2.digest,v2.digest,v2.digest,v2.digest,text,integer,uuid,v2.digest)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.spend_brain_admission(uuid,v2.digest,v2.digest,v2.digest,v2.digest,text,integer,uuid,v2.digest)
  TO v2_brain_gate;

-- Commit witness for A, in a later transaction than the spend: admitted only when upper < token expiry <= D.
-- A late or repeated witness leaves the token burned and never admits.
CREATE FUNCTION v2.witness_brain_admission(reservation uuid, jti_digest v2.digest) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  sample timestamptz;
  result text;
BEGIN
  IF v2.brain_issuance_service_environment('v2_brain_gate') IS NULL THEN RETURN NULL; END IF;
  PERFORM 1 FROM v2.brain_admission_spends s
  WHERE s.reservation_id = reservation AND s.jti_digest = witness_brain_admission.jti_digest AND s.outcome = 'unknown'
    AND s.gate_login = session_user AND s.spend_xid <> pg_current_xact_id() AND pg_xact_status(s.spend_xid) = 'committed'
  FOR UPDATE OF s;
  IF NOT FOUND THEN RETURN NULL; END IF;
  sample := clock_timestamp();
  UPDATE v2.brain_admission_spends s SET witnessed_upper = sample,
    outcome = CASE WHEN sample < r.token_expires_at THEN 'admitted' ELSE 'late' END
  FROM v2.brain_receiver_reservations r
  WHERE s.reservation_id = reservation AND r.reservation_id = s.reservation_id AND s.outcome = 'unknown'
  RETURNING s.outcome INTO result;
  RETURN result;
END
$$;
ALTER FUNCTION v2.witness_brain_admission(uuid,v2.digest) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.witness_brain_admission(uuid,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.witness_brain_admission(uuid,v2.digest) TO v2_brain_gate;

-- C. Persisted and committed before the protected read; the last reject-capable authority check.
CREATE FUNCTION v2.check_brain_execution(reservation uuid, jti_digest v2.digest, search_mode text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  written uuid;
BEGIN
  IF v2.brain_issuance_service_environment('v2_brain_gate') IS NULL THEN RETURN false; END IF;
  INSERT INTO v2.brain_execution_receipts AS e (reservation_id, search_mode, check_xid, checked_at)
  SELECT s.reservation_id, check_brain_execution.search_mode, pg_current_xact_id(), clock_timestamp()
  FROM v2.brain_admission_spends s JOIN v2.brain_receiver_reservations r USING (reservation_id)
  WHERE s.reservation_id = reservation AND s.jti_digest = check_brain_execution.jti_digest
    AND s.outcome = 'admitted' AND s.gate_login = session_user AND clock_timestamp() < r.token_expires_at
  ON CONFLICT DO NOTHING RETURNING e.reservation_id INTO written;
  RETURN written IS NOT NULL;
END
$$;
ALTER FUNCTION v2.check_brain_execution(uuid,v2.digest,text) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.check_brain_execution(uuid,v2.digest,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.check_brain_execution(uuid,v2.digest,text) TO v2_brain_gate;

-- E receipt. Called after the protected read started, so `clock_timestamp()` bounds E from above. Equality is late.
CREATE FUNCTION v2.finish_brain_execution(reservation uuid, jti_digest v2.digest, backend_operation text,
  result_digest v2.digest)
RETURNS TABLE (outcome text, executed_upper timestamptz, deadline timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  limit_at timestamptz;
  sample timestamptz;
  result text;
BEGIN
  IF v2.brain_issuance_service_environment('v2_brain_gate') IS NULL THEN RETURN; END IF;
  SELECT r.deadline INTO limit_at FROM v2.brain_execution_receipts e
    JOIN v2.brain_admission_spends s USING (reservation_id) JOIN v2.brain_receiver_reservations r USING (reservation_id)
  WHERE e.reservation_id = reservation AND s.jti_digest = finish_brain_execution.jti_digest
    AND s.gate_login = session_user AND e.outcome = 'checked' AND e.check_xid <> pg_current_xact_id()
    AND pg_xact_status(e.check_xid) = 'committed'
  FOR UPDATE OF e;
  IF NOT FOUND THEN RETURN; END IF;
  sample := clock_timestamp();
  UPDATE v2.brain_execution_receipts e SET executed_upper = sample,
    backend_operation = finish_brain_execution.backend_operation, result_digest = finish_brain_execution.result_digest,
    outcome = CASE WHEN sample < limit_at THEN 'timely' ELSE 'late' END
  WHERE e.reservation_id = reservation AND e.outcome = 'checked'
  RETURNING e.outcome INTO result;
  RETURN QUERY SELECT result, sample, limit_at;
END
$$;
ALTER FUNCTION v2.finish_brain_execution(uuid,v2.digest,text,v2.digest) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.finish_brain_execution(uuid,v2.digest,text,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.finish_brain_execution(uuid,v2.digest,text,v2.digest) TO v2_brain_gate;

-- Read-only reconciliation. Recovery never re-mints, re-spends or re-runs.
CREATE FUNCTION v2.read_brain_dispatch_ledger(dispatch v2.id)
RETURNS TABLE (reservation_id uuid, reserved boolean, spend_outcome text, execution_outcome text,
  result_digest v2.digest, request_digest v2.digest, deadline timestamptz, token_expires_at timestamptz,
  spend_sequence bigint, search_mode text, backend_operation text, executed_upper timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT r.reservation_id, true, s.outcome, e.outcome, e.result_digest, r.request_digest, r.deadline,
    r.token_expires_at, s.spend_sequence, e.search_mode, e.backend_operation, e.executed_upper
  FROM v2.brain_receiver_reservations r
  LEFT JOIN v2.brain_admission_spends s USING (reservation_id)
  LEFT JOIN v2.brain_execution_receipts e USING (reservation_id)
  WHERE r.dispatch_id = dispatch
    AND (v2.brain_issuance_service_environment('v2_brain_receiver') IS NOT NULL
      OR v2.brain_issuance_service_environment('v2_brain_gate') IS NOT NULL)
$$;
ALTER FUNCTION v2.read_brain_dispatch_ledger(v2.id) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.read_brain_dispatch_ledger(v2.id) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.read_brain_dispatch_ledger(v2.id) TO v2_brain_receiver, v2_brain_gate;

REVOKE CREATE ON SCHEMA v2 FROM v2_brain_issuance_definer;
