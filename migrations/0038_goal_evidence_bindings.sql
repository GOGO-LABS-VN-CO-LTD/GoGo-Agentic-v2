CREATE TABLE v2.goal_evidence_bindings (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  artifact_scope_id text NOT NULL CHECK (artifact_scope_id = scope_id),
  brain_id v2.id NOT NULL,
  evidence_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  digest v2.digest NOT NULL,
  origin jsonb NOT NULL,
  lineage jsonb NOT NULL,
  PRIMARY KEY (scope_id,goal_id,artifact_scope_id,brain_id,evidence_id,revision),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals,
  FOREIGN KEY (artifact_scope_id,brain_id,evidence_id,revision,digest)
    REFERENCES v2.artifacts (scope_id,brain_id,evidence_id,revision,digest)
);

ALTER TABLE v2.goal_evidence_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.goal_evidence_bindings FORCE ROW LEVEL SECURITY;

CREATE POLICY goal_evidence_read ON v2.goal_evidence_bindings FOR SELECT TO v2_app USING (
  (v2.owned(scope_id,'goal_read') OR v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'))
  AND v2.can_artifact(artifact_scope_id,brain_id,evidence_id,revision)
);
CREATE POLICY goal_evidence_provision ON v2.goal_evidence_bindings TO v2_provision USING (true) WITH CHECK (true);
CREATE POLICY goal_evidence_goal_lookup ON v2.goals FOR SELECT TO v2_provision USING (true);

GRANT SELECT ON v2.goal_evidence_bindings TO v2_app;
GRANT SELECT (scope_id,goal_id) ON v2.goals TO v2_provision;
GRANT SELECT, INSERT ON v2.goal_evidence_bindings TO v2_provision;
