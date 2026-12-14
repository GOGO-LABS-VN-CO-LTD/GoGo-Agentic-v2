CREATE TABLE v2.goal_reasoning_defaults (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id,goal_id),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals
);
ALTER TABLE v2.goal_reasoning_defaults ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.goal_reasoning_defaults FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON v2.goal_reasoning_defaults TO v2_app;
CREATE POLICY reasoning_defaults_read ON v2.goal_reasoning_defaults FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'));
CREATE POLICY reasoning_defaults_seed ON v2.goal_reasoning_defaults FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id,'dispatch') AND v2.setting('role')='service' AND v2.setting('channel')='worker');

CREATE TABLE v2.goal_role_routes (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  role v2.id NOT NULL CHECK (role IN ('challenger','supervisor','investigator','synthesis')),
  revision v2.counter NOT NULL CHECK (revision > 0),
  route jsonb NOT NULL,
  nonce v2.id NOT NULL,
  proof_digest v2.digest NOT NULL,
  audit jsonb NOT NULL,
  PRIMARY KEY (scope_id,goal_id,role,revision),
  UNIQUE (scope_id,nonce),
  FOREIGN KEY (scope_id,goal_id) REFERENCES v2.goals
);
ALTER TABLE v2.goal_role_routes ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.goal_role_routes FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON v2.goal_role_routes TO v2_app;
CREATE POLICY role_route_read ON v2.goal_role_routes FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'));
CREATE POLICY role_route_change ON v2.goal_role_routes FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id,'command') AND v2.setting('role')='owner'
    AND v2.setting('channel')='cli' AND EXISTS (
      SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id,g.owner_actor,g.owner_id)
        =(goal_role_routes.scope_id,goal_role_routes.goal_id,v2.setting('actor'),v2.setting('principal'))
    ));
