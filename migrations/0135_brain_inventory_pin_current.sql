-- I6d slice 5 F-02: before it polls, the reasoning worker asks whether its root-owned inventory pin names the current
-- inventory receipt of this deployment. It learns one boolean and reads no inventory, receipt or gate row itself.
-- Current means the receipt the last confirmed restore checked against the deployment pin: the gate is open and settled
-- and the gate's receipt belongs to this incarnation. Deployment approval (brain_issuance_proof_id) and a nonempty
-- inventory gate credential issuance only (v2.brain_issuance_lock_gate, D2 ships dormant); neither is a staleness fact.
CREATE FUNCTION v2.brain_inventory_pin_current(environment v2.id, pinned_digest v2.digest) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.recovery_gate g
    JOIN v2.brain_inventory_receipts r ON r.proof_id = g.brain_inventory_proof_id AND r.incarnation = g.registry_incarnation
    JOIN v2.deployment d ON d.environment_id = r.environment_id
    WHERE g.singleton AND g.is_open AND g.pending IS NULL AND NOT g.restore_required
      AND r.environment_id = environment AND r.inventory_digest = pinned_digest)
$$;
ALTER FUNCTION v2.brain_inventory_pin_current(v2.id,v2.digest) OWNER TO v2_owner;
REVOKE ALL ON FUNCTION v2.brain_inventory_pin_current(v2.id,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_inventory_pin_current(v2.id,v2.digest) TO v2_app;
GRANT SELECT ON v2.brain_inventory_receipts TO v2_app;
CREATE POLICY probe_app_read ON v2.brain_inventory_receipts FOR SELECT TO v2_app USING (true);
