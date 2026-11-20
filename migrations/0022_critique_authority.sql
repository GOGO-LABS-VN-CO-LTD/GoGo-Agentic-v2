REVOKE INSERT ON v2.plan_critique_entries FROM v2_app;
DROP POLICY scoped_insert ON v2.plan_critique_entries;
ALTER TABLE v2.plan_critique_entries ADD COLUMN attested boolean NOT NULL DEFAULT false;
ALTER TABLE v2.plan_critique_entries DROP CONSTRAINT plan_critique_entries_pkey;
ALTER TABLE v2.plan_critique_entries ADD PRIMARY KEY (scope_id,goal_id,plan_id,plan_digest,entry_id,attested);
DROP INDEX v2.plan_critique_fresh_session;
DROP INDEX v2.plan_critique_invocation;
CREATE UNIQUE INDEX plan_critique_fresh_session ON v2.plan_critique_entries (scope_id, (body->>'sessionId'))
  WHERE attested AND body->>'kind' = 'verdict';
CREATE UNIQUE INDEX plan_critique_invocation ON v2.plan_critique_entries (scope_id, (body->>'invocationId'))
  WHERE attested AND body->>'kind' = 'verdict';
CREATE POLICY critique_writer ON v2.plan_critique_entries TO v2_provision USING (true) WITH CHECK (attested);
GRANT SELECT, INSERT ON v2.plan_critique_entries TO v2_provision;

CREATE TABLE v2.plan_critique_drafts (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  plan_id v2.id NOT NULL,
  plan_digest v2.digest NOT NULL,
  ordinal bigint GENERATED ALWAYS AS IDENTITY,
  body jsonb NOT NULL,
  canonical_bytes text NOT NULL,
  PRIMARY KEY (scope_id,goal_id,plan_id,plan_digest),
  UNIQUE (scope_id,goal_id,ordinal),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals,
  CHECK (encode(sha256(convert_to(canonical_bytes,'UTF8')), 'hex') = plan_digest AND canonical_bytes::jsonb = body)
);
ALTER TABLE v2.plan_critique_drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.plan_critique_drafts FORCE ROW LEVEL SECURITY;
CREATE POLICY draft_read ON v2.plan_critique_drafts FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'));
CREATE POLICY draft_writer ON v2.plan_critique_drafts TO v2_provision USING (true) WITH CHECK (true);
GRANT SELECT ON v2.plan_critique_drafts TO v2_app;
GRANT SELECT, INSERT ON v2.plan_critique_drafts TO v2_provision;
GRANT USAGE ON SEQUENCE v2.plan_critique_drafts_ordinal_seq TO v2_provision;
