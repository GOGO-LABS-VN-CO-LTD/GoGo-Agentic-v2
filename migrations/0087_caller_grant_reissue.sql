CREATE TABLE v2.caller_grant_reissue_receipts (
  environment_id v2.id NOT NULL,
  nonce v2.id NOT NULL,
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  transition_receipt_id v2.digest NOT NULL REFERENCES v2.deployment_transition_receipts (receipt_id),
  proof_digest v2.digest NOT NULL UNIQUE,
  predecessor_control v2.id NOT NULL,
  predecessor_read v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (environment_id,nonce),
  UNIQUE (scope_id,predecessor_control),
  UNIQUE (scope_id,predecessor_read),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals,
  FOREIGN KEY (scope_id,predecessor_control) REFERENCES v2.grant_epochs,
  FOREIGN KEY (scope_id,predecessor_read) REFERENCES v2.grant_epochs,
  CHECK (predecessor_control <> predecessor_read)
);
ALTER TABLE v2.caller_grant_reissue_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.caller_grant_reissue_receipts FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON v2.caller_grant_reissue_receipts TO v2_provision;
CREATE POLICY caller_grant_reissue_receipt_read ON v2.caller_grant_reissue_receipts FOR SELECT TO v2_provision
  USING (session_user = 'g5_provision');
CREATE POLICY caller_grant_reissue_receipt_append ON v2.caller_grant_reissue_receipts FOR INSERT TO v2_provision
  WITH CHECK (session_user = 'g5_provision');

-- The caller holds the recovery gate lock, so a journal revoke cannot pass this check and race the inserts.
GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.caller_grant_reissue_revoked(s text, g text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT session_user <> 'g5_provision' OR EXISTS (
    SELECT 1 FROM v2.denials WHERE (scope_id,kind,target_id)=(s,'revoke_grant',g))
$$;
ALTER FUNCTION v2.caller_grant_reissue_revoked(text,text) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.caller_grant_reissue_revoked(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.caller_grant_reissue_revoked(text,text) TO v2_provision;
