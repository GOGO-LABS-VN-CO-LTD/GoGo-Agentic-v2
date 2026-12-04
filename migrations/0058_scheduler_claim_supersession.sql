ALTER TABLE v2.scheduler_claims
  DROP CONSTRAINT scheduler_claim_disposition,
  ADD CONSTRAINT scheduler_claim_disposition CHECK (
    disposition IN ('active','abandoned','leased','cancelled','released','superseded')
    AND num_nonnulls(run_id,attempt_id,session_id,lease_id,lease_epoch,worktree_id,request_digest) =
      CASE WHEN run_id IS NULL THEN 0 ELSE 7 END
    AND (run_id IS NOT NULL OR disposition NOT IN ('leased','cancelled','released'))
    AND (run_id IS NULL OR disposition NOT IN ('active','abandoned','superseded'))
    AND (verified_stop_digest IS NULL OR run_id IS NOT NULL)
  );

CREATE POLICY claim_lineage_plan_read ON v2.plan_versions FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'command'));
CREATE POLICY claim_lineage_decision_read ON v2.replan_decisions FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'command'));

CREATE FUNCTION v2.supersede_scheduler_claims() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  -- Both approval callers hold the Goal head lock. Workers take that lock
  -- before binding a claim, so lease history cannot race this update.
  IF v2.owned(NEW.scope_id,'command') IS NOT TRUE THEN RETURN NEW; END IF;

  -- A committed material decision links the old live plan to the final
  -- replacement. The replacement's planning parent may be a critique draft.
  WITH RECURSIVE lineage(plan_id,digest,scope_epoch) AS (
    SELECT p.plan_id,p.digest,h.scope_epoch::bigint
    FROM v2.goal_heads h JOIN v2.plan_versions p USING (scope_id,goal_id,plan_id)
    WHERE (h.scope_id,h.goal_id,h.plan_id,p.digest) = (NEW.scope_id,NEW.goal_id,NEW.plan_id,NEW.plan_digest)
      AND NEW.body->'scopeEpoch'=to_jsonb(h.scope_epoch)
      AND p.body->'scopeEpoch'=to_jsonb(h.scope_epoch)
    UNION ALL
    SELECT p.plan_id,p.digest,child.scope_epoch-1
    FROM lineage child
    JOIN v2.replan_decisions d ON (d.scope_id,d.goal_id)=(NEW.scope_id,NEW.goal_id)
      AND d.body->>'impact'='material'
      AND d.body->>'replacementPlanId'=child.plan_id AND d.body->>'replacementDigest'=child.digest
      AND d.body->'scopeEpoch'=to_jsonb(child.scope_epoch-1)
    JOIN v2.plan_versions p ON (p.scope_id,p.goal_id,p.plan_id)=(d.scope_id,d.goal_id,d.plan_id)
      AND d.body->>'beforeDigest'=p.digest AND p.body->'scopeEpoch'=d.body->'scopeEpoch'
  )
  UPDATE v2.scheduler_claims c SET disposition='superseded'
  FROM lineage ancestor
  WHERE (c.scope_id,c.goal_id)=(NEW.scope_id,NEW.goal_id)
    AND (c.plan_id,c.plan_digest,c.scope_epoch)=(ancestor.plan_id,ancestor.digest,ancestor.scope_epoch)
    AND ancestor.plan_id<>NEW.plan_id AND c.disposition='active' AND c.run_id IS NULL
    AND NOT EXISTS (SELECT 1 FROM v2.leases l
      WHERE (l.scope_id,l.goal_id,l.plan_id,l.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id));
  RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION v2.supersede_scheduler_claims() FROM PUBLIC;
CREATE TRIGGER scheduler_claim_supersession AFTER INSERT ON v2.approvals
  FOR EACH ROW WHEN (NEW.task_id IS NULL AND NEW.body->>'decision'='approve')
  EXECUTE FUNCTION v2.supersede_scheduler_claims();
