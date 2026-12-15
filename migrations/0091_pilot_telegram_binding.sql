-- Provisioning must fence policy changes before it reads the Owner and current review.
CREATE FUNCTION v2.lock_telegram_provision(watermark text, head_hash text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE((SELECT is_open AND pending IS NULL AND NOT restore_required
    AND watermark::text = $1 AND head = $2 FROM v2.recovery_gate WHERE singleton FOR UPDATE), false)
$$;
GRANT CREATE ON SCHEMA v2 TO v2_recovery;
ALTER FUNCTION v2.lock_telegram_provision(text,text) OWNER TO v2_recovery;
REVOKE CREATE ON SCHEMA v2 FROM v2_recovery;
REVOKE ALL ON FUNCTION v2.lock_telegram_provision(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_telegram_provision(text,text) TO v2_provision;

GRANT SELECT (owner_actor,owner_id) ON v2.goals TO v2_provision;
GRANT SELECT (revision,scope_epoch) ON v2.goal_heads TO v2_provision;
CREATE POLICY telegram_provision_review ON v2.owner_reviews FOR SELECT TO v2_provision
  USING (v2.owned(scope_id,'command'));
CREATE POLICY telegram_provision_response ON v2.owner_review_responses FOR SELECT TO v2_provision
  USING (v2.owned(scope_id,'command'));
CREATE POLICY telegram_provision_outbox ON v2.outbox FOR SELECT TO v2_provision
  USING (v2.owned(scope_id,'command'));
CREATE POLICY telegram_provision_review_receipt ON v2.policy_decisions FOR SELECT TO v2_provision
  USING (v2.owned(scope_id,'command') AND channel='cli' AND operation='owner_review.open' AND outcome='allow');
GRANT SELECT (scope_id,goal_id,review_id,sequence,source_sequence,body) ON v2.owner_reviews TO v2_provision;
GRANT SELECT (scope_id,goal_id,review_id) ON v2.owner_review_responses TO v2_provision;
GRANT SELECT (scope_id,goal_id,sequence,command_id,body) ON v2.outbox TO v2_provision;
GRANT SELECT (scope_id,goal_id,command_id,environment_id,actor_id,principal_id,session_id,binding_kind)
  ON v2.policy_decisions TO v2_provision;
GRANT EXECUTE ON FUNCTION v2.live_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text,text)
  TO v2_provision;
