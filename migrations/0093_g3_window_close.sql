CREATE TABLE v2.g3_window_close_receipts (
  scope_id text NOT NULL,
  window_id v2.id NOT NULL,
  proof_digest v2.digest NOT NULL,
  claims jsonb NOT NULL,
  original_ends_at timestamptz NOT NULL,
  closed_at timestamptz NOT NULL CHECK (closed_at < original_ends_at),
  PRIMARY KEY (scope_id,window_id),
  FOREIGN KEY (scope_id,window_id) REFERENCES v2.reasoning_windows
);
ALTER TABLE v2.g3_window_close_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.g3_window_close_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY g3_window_close_receipt_read ON v2.g3_window_close_receipts FOR SELECT TO v2_owner
  USING (session_user='g5_check_ingest');
CREATE POLICY g3_window_close_receipt_insert ON v2.g3_window_close_receipts FOR INSERT TO v2_owner
  WITH CHECK (session_user='g5_check_ingest');
CREATE POLICY g3_window_close_original_terms ON v2.g3_window_close_receipts FOR SELECT TO v2_provision
  USING (true);
GRANT SELECT (scope_id,window_id,original_ends_at) ON v2.g3_window_close_receipts TO v2_provision;

CREATE POLICY g3_window_close_read ON v2.reasoning_windows FOR SELECT TO v2_owner
  USING (session_user='g5_check_ingest' AND lane='g3');
CREATE POLICY g3_window_close_update ON v2.reasoning_windows FOR UPDATE TO v2_owner
  USING (session_user='g5_check_ingest' AND lane='g3')
  WITH CHECK (session_user='g5_check_ingest' AND lane='g3');
CREATE POLICY g3_window_close_goal_read ON v2.goals FOR SELECT TO v2_owner
  USING (session_user='g5_check_ingest');
CREATE POLICY g3_window_close_head_read ON v2.goal_heads FOR SELECT TO v2_owner
  USING (session_user='g5_check_ingest');
CREATE POLICY g3_window_close_lease_read ON v2.leases FOR SELECT TO v2_owner
  USING (session_user='g5_check_ingest');
CREATE POLICY g3_window_close_execution_read ON v2.executions FOR SELECT TO v2_owner
  USING (session_user='g5_check_ingest');
CREATE POLICY g3_window_close_request_read ON v2.request_bindings FOR SELECT TO v2_owner
  USING (session_user='g5_check_ingest' AND request_namespace='g5-pilot');

-- Share the Goal lock (the second lock in lock_budget) with reservations.
-- Close needs no account lock because it neither reads account totals nor changes caps.
-- Writers that can create live execution work take the same transaction fence.
CREATE FUNCTION v2.lock_g3_goal_work() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,v2,pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.scope_id || '/' || NEW.goal_id, 38002));
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION v2.lock_g3_goal_work() FROM PUBLIC;

CREATE TRIGGER g3_window_close_execution_fence BEFORE INSERT OR UPDATE OF scope_id,goal_id,body ON v2.executions
  FOR EACH ROW WHEN ((NEW.body->>'state' IN ('succeeded','failed','cancelled')) IS NOT TRUE)
  EXECUTE FUNCTION v2.lock_g3_goal_work();
CREATE TRIGGER g3_window_close_lease_fence BEFORE INSERT OR UPDATE OF scope_id,goal_id,state ON v2.leases
  FOR EACH ROW WHEN (NEW.state IN ('held','stop_unconfirmed'))
  EXECUTE FUNCTION v2.lock_g3_goal_work();

-- The isolated verification login attests that the CLI checked the pinned Owner signature.
CREATE FUNCTION v2.close_g3_window(p_claims jsonb, p_digest v2.digest, p_scope text, p_root v2.id,
  p_workflow v2.digest, p_logical_run v2.id, p_key v2.digest, p_epoch bigint, p_external v2.digest, p_watermark text, p_head text)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp SET timezone='UTC' AS $$
DECLARE
  target_goal v2.id := p_claims->>'goalId';
  target_window v2.id := p_claims->>'windowId';
  target_generation integer := (p_claims->>'generation')::integer;
  target_owner text := p_claims#>>'{owner,principalId}';
  target_actor text := p_claims#>>'{owner,actorId}';
  target_env text := p_claims->>'environmentId';
  target_run text := p_claims->>'runId';
  binding v2.budget_window_bindings%ROWTYPE;
  target v2.reasoning_windows%ROWTYPE;
  saved v2.g3_window_close_receipts%ROWTYPE;
  now_at timestamptz;
BEGIN
  IF session_user <> 'g5_check_ingest' OR current_setting('transaction_isolation') <> 'read committed'
    OR p_claims->>'action' IS DISTINCT FROM 'close-window'
    OR v2.json_scope(p_claims->'scope') IS DISTINCT FROM p_scope
    OR v2.lock_open_gate(p_watermark,p_head) IS NOT TRUE THEN
    RETURN jsonb_build_object('denial','window_close_authority');
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(p_scope || '/' || target_goal, 38002));
  IF NOT EXISTS (SELECT 1 FROM v2.deployment d JOIN v2.g5_owner_key_pin k USING (singleton,environment_id)
      WHERE d.singleton AND d.environment_id=target_env AND d.policy_digest=p_claims->>'policyDigest' AND k.spki_digest=p_key)
    OR NOT EXISTS (SELECT 1 FROM v2.resolve_principal('cli',p_external,p_scope) m
      WHERE (m.principal_id,m.actor_id,m.epoch,m.role)=(target_owner,target_actor,p_epoch,'owner')) THEN
    RETURN jsonb_build_object('denial','window_close_authority');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM v2.pilot_window_owners p
      WHERE (p.scope_id,p.window_id,p.goal_id)=(p_scope,target_window,target_goal)) THEN
    RETURN jsonb_build_object('denial','window_close_binding');
  END IF;
  SELECT * INTO binding FROM v2.budget_window_bindings b WHERE (b.scope_id,b.window_id)=(p_scope,target_window);
  IF FOUND THEN
    IF (binding.goal_id,binding.logical_run_id,binding.generation,binding.lane)
        IS DISTINCT FROM (target_goal,p_logical_run,target_generation,'g3'::text) THEN
      RETURN jsonb_build_object('denial','window_close_binding');
    END IF;
  ELSIF (target_window,target_generation) IS DISTINCT FROM (p_root,0) THEN
    RETURN jsonb_build_object('denial','window_close_binding');
  END IF;
  -- A provisioned root can predate intake. Once the Goal exists, its actual
  -- request alias and pinned Owner must also match the proof.
  IF (binding.window_id IS NOT NULL OR EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id)=(p_scope,target_goal)))
    AND NOT EXISTS (SELECT 1 FROM v2.goals g JOIN v2.goal_heads h USING (scope_id,goal_id)
      JOIN v2.request_bindings r USING (scope_id,goal_id)
      WHERE (g.scope_id,g.goal_id,g.owner_id,g.owner_actor)=(p_scope,target_goal,target_owner,target_actor)
        AND g.body->>'environmentId'=target_env AND h.workflow_key=p_workflow
        AND (r.environment_id,r.request_namespace,r.request_id)=(target_env,'g5-pilot',target_run)) THEN
    RETURN jsonb_build_object('denial','window_close_binding');
  END IF;

  SELECT * INTO saved FROM v2.g3_window_close_receipts r WHERE (r.scope_id,r.window_id)=(p_scope,target_window);
  IF FOUND THEN
    IF (saved.proof_digest,saved.claims) IS DISTINCT FROM (p_digest,p_claims) THEN
      RETURN jsonb_build_object('denial','window_close_conflict');
    END IF;
  ELSE
    SELECT * INTO target FROM v2.reasoning_windows w
      WHERE (w.scope_id,w.window_id,w.lane)=(p_scope,target_window,'g3') FOR UPDATE;
    IF NOT FOUND THEN RETURN jsonb_build_object('denial','window_close_binding'); END IF;
    IF EXISTS (SELECT 1 FROM v2.leases l WHERE (l.scope_id,l.goal_id)=(p_scope,target_goal) AND l.state <> 'released') THEN
      RETURN jsonb_build_object('denial','window_close_lease_live');
    END IF;
    IF EXISTS (SELECT 1 FROM v2.executions e WHERE (e.scope_id,e.goal_id)=(p_scope,target_goal)
        AND (e.body->>'state' IN ('succeeded','failed','cancelled')) IS NOT TRUE) THEN
      RETURN jsonb_build_object('denial','window_close_execution_live');
    END IF;
    IF EXISTS (
      SELECT 1 FROM v2.g3_reservations r JOIN v2.usage_reservations u USING (scope_id,invocation_id)
      WHERE r.scope_id=p_scope AND (r.window_id=target_window OR u.goal_id=target_goal)
        AND NOT EXISTS (SELECT 1 FROM v2.usage_ledger s
          WHERE (s.scope_id,s.invocation_id,s.account_id,s.kind)=(u.scope_id,u.invocation_id,u.account_id,'settlement'))
    ) THEN RETURN jsonb_build_object('denial','window_close_settlement_pending'); END IF;

    now_at := clock_timestamp();
    IF ((p_claims->>'expiresAt')::timestamptz > now_at) IS NOT TRUE THEN
      RETURN jsonb_build_object('denial','window_close_proof_expired');
    END IF;
    IF now_at <= target.starts_at OR now_at >= target.ends_at THEN
      RETURN jsonb_build_object('denial','window_close_inactive');
    END IF;
    UPDATE v2.reasoning_windows SET ends_at=now_at WHERE (scope_id,window_id)=(p_scope,target_window);
    INSERT INTO v2.g3_window_close_receipts VALUES (p_scope,target_window,p_digest,p_claims,target.ends_at,now_at)
      RETURNING * INTO saved;
  END IF;
  RETURN jsonb_build_object('receipt', saved.claims || jsonb_build_object(
    'scopeId',saved.scope_id,'proofDigest',saved.proof_digest,'originalEndsAt',saved.original_ends_at,'closedAt',saved.closed_at));
END $$;
REVOKE ALL ON FUNCTION v2.close_g3_window(jsonb,v2.digest,text,v2.id,v2.digest,v2.id,v2.digest,bigint,v2.digest,text,text) FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname='g5_check_ingest') THEN
    GRANT EXECUTE ON FUNCTION v2.close_g3_window(
      jsonb,v2.digest,text,v2.id,v2.digest,v2.id,v2.digest,bigint,v2.digest,text,text) TO g5_check_ingest;
  END IF;
END $$;
