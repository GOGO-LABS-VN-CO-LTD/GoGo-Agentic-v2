-- Keep the existing release transaction and receipt format for previously signed proofs.
ALTER FUNCTION v2.release_stopped_claim(text,jsonb,v2.digest,v2.digest) RENAME TO release_stopped_claim_fenced;
REVOKE EXECUTE ON FUNCTION v2.release_stopped_claim_fenced(text,jsonb,v2.digest,v2.digest) FROM v2_app;

GRANT SELECT (scope_id,goal_id,task_id,action_id) ON v2.g5_publish_dispatches TO v2_policy;
GRANT SELECT (action_id) ON v2.g5_publish_effect_deliveries TO v2_policy;
CREATE POLICY owner_recovery_read ON v2.g5_publish_dispatches FOR SELECT TO v2_policy
  USING (v2.g5_preplan_close_actor(scope_id));

CREATE FUNCTION v2.release_stopped_claim(s text, payload jsonb, proof v2.digest, attestation v2.digest)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
DECLARE
  claims jsonb := payload->'claims';
  target jsonb := claims->'path';
  g v2.id := target->>'goalId';
  task v2.id := target->>'taskId';
  publish_key v2.digest := payload->>'prePublishAction';
BEGIN
  IF attestation IS NULL OR (claims->>'publicationProofDigest' IS NULL AND publish_key IS NULL) THEN
    RETURN v2.release_stopped_claim_fenced(s,payload,proof,attestation);
  END IF;

  IF claims->>'publicationProofDigest' IS NULL OR publish_key IS NULL OR proof IS NULL
    OR NOT v2.g5_owner_recovery_actor(s,payload->>'ownerSession',payload->>'ownerKeyDigest')
    OR sha256(decode(attestation,'hex')) IS DISTINCT FROM sha256(decode(v2.preplan_close_attestation(payload,proof),'hex')) THEN
    RETURN NULL;
  END IF;

  -- Keep the Goal locked through the existing claim and lease fences. In this pre-publish
  -- path even a recorded absence is evidence of a prior preparation and refuses release.
  PERFORM 1 FROM v2.goal_heads h JOIN v2.goals goal USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id,goal.owner_actor,goal.owner_id)=(s,g,v2.setting('actor'),v2.setting('principal'))
      AND goal.body->>'environmentId'=claims->>'environmentId' FOR UPDATE OF h;
  IF NOT FOUND THEN RETURN NULL; END IF;

  IF EXISTS (SELECT 1 FROM v2.action_intents i WHERE (i.scope_id,i.goal_id,i.task_id,i.action_id)=(s,g,task,publish_key))
    OR EXISTS (SELECT 1 FROM v2.delivery_attempts d WHERE (d.scope_id,d.goal_id,d.task_id,d.action_id)=(s,g,task,publish_key))
    OR EXISTS (SELECT 1 FROM v2.effect_receipts r WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id)=(s,g,task,publish_key))
    OR EXISTS (SELECT 1 FROM v2.g5_publish_dispatches d WHERE (d.scope_id,d.goal_id,d.task_id,d.action_id)=(s,g,task,publish_key))
    OR EXISTS (SELECT 1 FROM v2.g5_publish_effect_deliveries d WHERE (d.scope_id,d.goal_id,d.task_id,d.action_id)=(s,g,task,publish_key))
    OR EXISTS (SELECT 1 FROM v2.g5_publish_effect_dispatches d WHERE (d.scope_id,d.goal_id,d.task_id,d.action_id)=(s,g,task,publish_key))
    OR EXISTS (SELECT 1 FROM v2.g5_publish_quarantines q WHERE (q.scope_id,q.goal_id,q.task_id,q.action_id)=(s,g,task,publish_key)) THEN
    RETURN NULL;
  END IF;
  RETURN v2.release_stopped_claim_fenced(s,payload,proof,attestation);
END $$;
-- 0093 revoked schema CREATE. The new owner needs it for the ownership transfer.
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.release_stopped_claim(text,jsonb,v2.digest,v2.digest) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.release_stopped_claim(text,jsonb,v2.digest,v2.digest) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.release_stopped_claim(text,jsonb,v2.digest,v2.digest) TO v2_app;
