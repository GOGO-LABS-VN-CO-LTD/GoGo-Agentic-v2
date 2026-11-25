-- G4 PR-D/D2b-1. Bind ticket consumption to the authenticated worker roster row.
CREATE FUNCTION v2.lock_brain_worker_binding(p_login name, p_environment v2.id, p_workload v2.id) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT true FROM v2.brain_read_worker_logins w
  WHERE (w.login_name,w.environment_id,w.workload_id) = (p_login,p_environment,p_workload)
  FOR SHARE OF w
$$;
ALTER FUNCTION v2.lock_brain_worker_binding(name,v2.id,v2.id) OWNER TO v2_owner;
REVOKE ALL ON FUNCTION v2.lock_brain_worker_binding(name,v2.id,v2.id) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_brain_worker_binding(name,v2.id,v2.id) TO v2_brain_issuance_definer;

GRANT CREATE ON SCHEMA v2 TO v2_brain_issuance_definer;

-- BR001 reports expiry only after the phase's caller and binding checks. No material is returned.
CREATE FUNCTION v2.consume_brain_read_ticket_v2(ticket_digest v2.digest, peer_workload v2.id,
  peer_worker_login text, invocation_digest v2.digest,
  proof v2.brain_read_head)
RETURNS TABLE (consume_id uuid, credential_ref v2.id, cognee_user_id uuid, provider_instance v2.id,
  endpoint_id v2.id, dataset_id uuid, deadline timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  t v2.brain_read_tickets%ROWTYPE;
  incarnation bigint;
  environment v2.id := v2.brain_issuance_service_environment('v2_brain_broker');
  reference v2.id;
  key uuid;
BEGIN
  IF environment IS NULL THEN RETURN; END IF;
  incarnation := v2.brain_issuance_lock_gate(proof);
  IF incarnation IS NULL THEN RETURN; END IF;
  SELECT x.* INTO t FROM v2.brain_read_tickets x WHERE x.ticket_digest = consume_brain_read_ticket_v2.ticket_digest;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM v2.brain_issuance_lock_keys(v2.brain_ticket_invocation(t),t.principal_id);
  SELECT x.* INTO t FROM v2.brain_read_tickets x WHERE x.ticket_digest = consume_brain_read_ticket_v2.ticket_digest;
  IF NOT FOUND OR (t.registry_incarnation = incarnation AND t.inventory_digest = proof.inventory_digest
      AND t.environment_id = environment AND t.workload_id = peer_workload
      AND t.worker_login::text COLLATE "C" = peer_worker_login COLLATE "C"
      AND t.invocation_digest_v1 = invocation_digest) IS NOT TRUE THEN RETURN; END IF;
  IF v2.lock_brain_worker_binding(t.worker_login,t.environment_id,t.workload_id) IS NOT TRUE THEN RETURN; END IF;
  IF t.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'brain_read_expired' USING ERRCODE = 'BR001';
  END IF;
  reference := v2.brain_issuance_live(t,clock_timestamp());
  IF reference IS NULL THEN RETURN; END IF;
  INSERT INTO v2.brain_ticket_consumptions AS c (ticket_id,consumed_at)
    VALUES (t.ticket_id,clock_timestamp()) ON CONFLICT DO NOTHING RETURNING c.consume_id INTO key;
  IF key IS NOT NULL THEN
    RETURN QUERY SELECT key,reference,t.cognee_user_id,t.provider_instance,t.endpoint_id,t.dataset_id,t.expires_at;
  END IF;
END
$$;
ALTER FUNCTION v2.consume_brain_read_ticket_v2(v2.digest,v2.id,text,v2.digest,v2.brain_read_head) OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.consume_brain_read_ticket_v2(v2.digest,v2.id,text,v2.digest,v2.brain_read_head) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.consume_brain_read_ticket_v2(v2.digest,v2.id,text,v2.digest,v2.brain_read_head) TO v2_brain_broker;

REVOKE CREATE ON SCHEMA v2 FROM v2_brain_issuance_definer;
REVOKE EXECUTE ON FUNCTION v2.consume_brain_read_ticket(v2.digest,v2.id,v2.digest,v2.brain_read_head) FROM v2_brain_broker;
