-- TGP-P1b (#574): the trusted Telegram intake provisioner writes a request's whole direct evidence in one
-- v2_provision transaction, but goal_evidence_origins is written only by v2_app. This narrow function lets that
-- transaction classify exactly one ref `direct`: the Goal's own `input` binding, with the same digest, in the
-- Product's commissioned `telegram-intake` Brain. The same origin again is a no-op; anything else is refused.
GRANT SELECT ON v2.goal_evidence_bindings TO v2_policy;
CREATE POLICY telegram_intake_direct_binding_lookup ON v2.goal_evidence_bindings FOR SELECT TO v2_policy USING (
  brain_id = 'telegram-intake' AND artifact_scope_id = scope_id AND origin->>'kind' = 'input'
);
GRANT SELECT, INSERT ON v2.goal_evidence_origins TO v2_policy;
CREATE POLICY telegram_intake_direct_origin_lookup ON v2.goal_evidence_origins FOR SELECT TO v2_policy USING (
  brain_id = 'telegram-intake' AND evidence_scope_id = scope_id
);
CREATE POLICY telegram_intake_direct_origin_append ON v2.goal_evidence_origins FOR INSERT TO v2_policy WITH CHECK (
  origin = 'direct' AND brain_id = 'telegram-intake' AND evidence_scope_id = scope_id
  AND EXISTS (SELECT 1 FROM v2.goal_evidence_bindings b
    WHERE (b.scope_id, b.goal_id, b.artifact_scope_id, b.brain_id, b.evidence_id, b.revision, b.digest)
      = (goal_evidence_origins.scope_id, goal_evidence_origins.goal_id, goal_evidence_origins.evidence_scope_id,
         goal_evidence_origins.brain_id, goal_evidence_origins.evidence_id, goal_evidence_origins.revision,
         goal_evidence_origins.digest)
      AND b.origin->>'kind' = 'input')
);

GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.record_direct_intake_origin(goal_scope text, goal text, intake_brain text, evidence text,
  evidence_revision bigint, evidence_digest text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  saved record;
BEGIN
  IF intake_brain IS DISTINCT FROM 'telegram-intake'
    OR NOT EXISTS (SELECT 1 FROM v2.brains br WHERE (br.scope_id, br.brain_id) = (goal_scope, intake_brain)
      AND br.body->>'kind' = 'product')
    OR NOT EXISTS (SELECT 1 FROM v2.goal_evidence_bindings b
      WHERE (b.scope_id, b.goal_id, b.artifact_scope_id, b.brain_id, b.evidence_id, b.revision, b.digest)
        = (goal_scope, goal, goal_scope, intake_brain, evidence, evidence_revision, evidence_digest)
        AND b.origin->>'kind' = 'input') THEN
    RAISE EXCEPTION 'direct_intake_origin_denied' USING ERRCODE = '42501';
  END IF;
  -- The same per-key lock recordOrigin takes (brain-snapshots.ts), so a concurrent first write observes the winner.
  PERFORM pg_advisory_xact_lock(hashtextextended('["goal_evidence_origins",' || to_json(goal_scope)::text || ','
    || to_json(goal)::text || ',' || to_json(goal_scope)::text || ',' || to_json(intake_brain)::text || ','
    || to_json(evidence)::text || ',' || evidence_revision::text || ']', 0));
  SELECT o.origin, o.digest INTO saved FROM v2.goal_evidence_origins o
    WHERE (o.scope_id, o.goal_id, o.evidence_scope_id, o.brain_id, o.evidence_id, o.revision)
      = (goal_scope, goal, goal_scope, intake_brain, evidence, evidence_revision);
  IF FOUND THEN
    IF saved.origin = 'direct' AND saved.digest = evidence_digest THEN RETURN; END IF;
    RAISE EXCEPTION 'evidence_origin_conflict' USING ERRCODE = '23505';
  END IF;
  INSERT INTO v2.goal_evidence_origins (scope_id, goal_id, evidence_scope_id, brain_id, evidence_id, revision, digest, origin)
    VALUES (goal_scope, goal, goal_scope, intake_brain, evidence, evidence_revision, evidence_digest, 'direct');
END $$;
ALTER FUNCTION v2.record_direct_intake_origin(text,text,text,text,bigint,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.record_direct_intake_origin(text,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_direct_intake_origin(text,text,text,text,bigint,text) TO v2_provision;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
