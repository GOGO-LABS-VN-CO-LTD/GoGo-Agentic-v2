-- G4 PR-D/D2b-2. Bind ingress claims to the authenticated worker roster row.
GRANT CREATE ON SCHEMA v2 TO v2_brain_issuance_definer;

CREATE FUNCTION v2.claim_brain_forward_v2(handle_digest v2.digest, peer_workload v2.id,
  peer_worker_login text, request_binding v2.brain_forward_request,
  dispatch_nonce_digest v2.digest, dispatch_xid xid8)
RETURNS TABLE (claim_id uuid, provider_instance v2.id, endpoint_id v2.id)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  t v2.brain_read_tickets%ROWTYPE;
  j v2.brain_jwt_issuances%ROWTYPE;
  incarnation bigint;
  environment v2.id := v2.brain_issuance_service_environment('v2_brain_ingress');
  key uuid;
BEGIN
  IF environment IS NULL THEN RETURN; END IF;
  incarnation := v2.brain_issuance_lock_gate(request_binding.head);
  IF incarnation IS NULL THEN RETURN; END IF;
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    JOIN v2.brain_jwt_issuances y USING (consume_id) WHERE y.handle_digest = claim_brain_forward_v2.handle_digest;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM v2.brain_issuance_lock_keys(v2.brain_ticket_invocation(t),t.principal_id);
  SELECT x.* INTO t FROM v2.brain_read_tickets x JOIN v2.brain_ticket_consumptions c USING (ticket_id)
    JOIN v2.brain_jwt_issuances y USING (consume_id) WHERE y.handle_digest = claim_brain_forward_v2.handle_digest;
  IF NOT FOUND OR (t.registry_incarnation = incarnation AND t.inventory_digest = (request_binding.head).inventory_digest
      AND t.environment_id = environment AND t.workload_id = peer_workload
      AND t.worker_login::text COLLATE "C" = peer_worker_login COLLATE "C"
      AND dispatch_xid <> pg_current_xact_id() AND pg_xact_status(dispatch_xid) = 'in progress') IS NOT TRUE THEN RETURN; END IF;
  IF v2.lock_brain_worker_binding(t.worker_login,t.environment_id,t.workload_id) IS NOT TRUE THEN RETURN; END IF;
  SELECT y.* INTO j FROM v2.brain_jwt_issuances y WHERE y.handle_digest = claim_brain_forward_v2.handle_digest;
  IF v2.brain_forward_request_matches(t,j,request_binding) IS NOT TRUE THEN RETURN; END IF;
  IF least(j.expires_at,request_binding.deadline) <= clock_timestamp() THEN
    RAISE EXCEPTION 'brain_read_expired' USING ERRCODE = 'BR001';
  END IF;
  IF v2.brain_issuance_live(t,clock_timestamp()) IS NULL THEN RETURN; END IF;
  INSERT INTO v2.brain_forward_claims AS f
    (issuance_id,dispatch_nonce_digest,dispatch_xid,request_id,method,request_path,request_binding_digest,claimed_at)
  VALUES (j.issuance_id,claim_brain_forward_v2.dispatch_nonce_digest,claim_brain_forward_v2.dispatch_xid,
    request_binding.request_id,request_binding.method,
    request_binding.path,v2.brain_forward_request_digest(request_binding),clock_timestamp())
  ON CONFLICT DO NOTHING RETURNING f.claim_id INTO key;
  IF key IS NOT NULL THEN
    RETURN QUERY SELECT key,t.provider_instance,t.endpoint_id;
  END IF;
END
$$;
ALTER FUNCTION v2.claim_brain_forward_v2(v2.digest,v2.id,text,v2.brain_forward_request,v2.digest,xid8)
  OWNER TO v2_brain_issuance_definer;
REVOKE ALL ON FUNCTION v2.claim_brain_forward_v2(v2.digest,v2.id,text,v2.brain_forward_request,v2.digest,xid8) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claim_brain_forward_v2(v2.digest,v2.id,text,v2.brain_forward_request,v2.digest,xid8) TO v2_brain_ingress;

REVOKE CREATE ON SCHEMA v2 FROM v2_brain_issuance_definer;
REVOKE EXECUTE ON FUNCTION v2.claim_brain_forward(v2.digest,v2.id,v2.brain_forward_request,v2.digest,xid8) FROM v2_brain_ingress;
