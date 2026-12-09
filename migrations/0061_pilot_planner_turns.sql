CREATE TABLE v2.pilot_planning_envelopes (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  envelope_digest v2.digest NOT NULL,
  manifest_digest v2.digest NOT NULL,
  PRIMARY KEY (scope_id, goal_id),
  UNIQUE (scope_id, goal_id, actor_id, principal_id, revision, envelope_digest, manifest_digest),
  FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals
);
ALTER TABLE v2.pilot_planning_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.pilot_planning_envelopes FORCE ROW LEVEL SECURITY;
CREATE POLICY pilot_envelope_principal ON v2.pilot_planning_envelopes TO v2_app USING (
  v2.owned(scope_id,'dispatch') AND actor_id=v2.setting('actor') AND principal_id=v2.setting('principal')
    AND v2.setting('role')='service' AND v2.setting('channel')='worker'
);
GRANT SELECT, INSERT ON v2.pilot_planning_envelopes TO v2_app;

CREATE TABLE v2.pilot_planner_turns (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  invocation_id v2.id NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  revision v2.counter NOT NULL,
  envelope_digest v2.digest NOT NULL,
  manifest_digest v2.digest NOT NULL,
  fence_digest v2.digest NOT NULL,
  lease_id v2.id NOT NULL,
  lease_expires_at timestamptz NOT NULL,
  started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  observation jsonb,
  author jsonb,
  PRIMARY KEY (scope_id, goal_id),
  UNIQUE (scope_id, invocation_id),
  FOREIGN KEY (scope_id, goal_id, actor_id, principal_id, revision, envelope_digest, manifest_digest)
    REFERENCES v2.pilot_planning_envelopes (scope_id, goal_id, actor_id, principal_id, revision, envelope_digest, manifest_digest),
  FOREIGN KEY (scope_id, invocation_id) REFERENCES v2.usage_reservations,
  CHECK (lease_expires_at > started_at),
  CHECK (author IS NULL OR observation IS NOT NULL)
);
ALTER TABLE v2.pilot_planner_turns ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.pilot_planner_turns FORCE ROW LEVEL SECURITY;
CREATE POLICY pilot_planner_principal ON v2.pilot_planner_turns TO v2_app USING (
  v2.owned(scope_id,'dispatch') AND actor_id=v2.setting('actor') AND principal_id=v2.setting('principal')
    AND v2.setting('role')='service' AND v2.setting('channel')='worker'
);
GRANT SELECT, INSERT ON v2.pilot_planner_turns TO v2_app;
GRANT UPDATE (observation, author) ON v2.pilot_planner_turns TO v2_app;

CREATE FUNCTION v2.freeze_pilot_planner_readback() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,v2 AS $$
BEGIN
  IF current_user='v2_app' AND ((TG_OP='INSERT' AND num_nonnulls(NEW.observation,NEW.author)>0)
      OR (TG_OP='UPDATE' AND ((OLD.observation IS NOT NULL AND OLD.observation IS DISTINCT FROM NEW.observation)
        OR (OLD.author IS NOT NULL AND OLD.author IS DISTINCT FROM NEW.author)))) THEN
    RAISE EXCEPTION 'pilot_planner_readback_conflict' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER pilot_planner_readback_is_immutable BEFORE INSERT OR UPDATE ON v2.pilot_planner_turns
  FOR EACH ROW EXECUTE FUNCTION v2.freeze_pilot_planner_readback();

CREATE POLICY pilot_planner_policy_link ON v2.pilot_planner_turns FOR SELECT TO v2_policy
  USING (scope_id=v2.selected_scope() AND actor_id=v2.setting('actor') AND principal_id=v2.setting('principal'));
GRANT SELECT ON v2.pilot_planner_turns TO v2_policy;

CREATE OR REPLACE FUNCTION v2.check_policy_allow_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF (CASE NEW.binding_kind
    WHEN 'command' THEN NOT EXISTS (SELECT 1 FROM v2.inbox i
      WHERE (i.scope_id, i.goal_id, i.command_id, i.actor_id, i.principal_id) =
        (NEW.scope_id, NEW.goal_id, NEW.command_id, NEW.actor_id, NEW.principal_id))
    -- An attempt reconciled as absent never started, so reconcile needs only the attempt and lease.
    WHEN 'attempt' THEN NOT EXISTS (SELECT 1 FROM v2.delivery_attempts a
      WHERE (a.scope_id, a.attempt_id, a.lease_id, a.lease_epoch) =
        (NEW.scope_id, NEW.attempt_id, NEW.lease_id, NEW.lease_epoch)
        AND (a.started_at IS NOT NULL OR NEW.operation = 'effect.reconcile'))
      AND NOT (NEW.operation = 'effect.preplan_read' AND NEW.lease_epoch = 1 AND EXISTS (
        SELECT 1 FROM v2.pilot_planner_turns p WHERE (p.scope_id,p.invocation_id,p.lease_id,p.actor_id,p.principal_id) =
          (NEW.scope_id,NEW.attempt_id,NEW.lease_id,NEW.actor_id,NEW.principal_id)))
    WHEN 'legacy_attempt' THEN NOT EXISTS (SELECT 1 FROM v2.delivery_attempts a
      WHERE (a.scope_id, a.attempt_id) = (NEW.scope_id, NEW.attempt_id) AND a.lease_id IS NULL)
    WHEN 'invocation' THEN NOT EXISTS (SELECT 1 FROM v2.usage_reservations u
      WHERE (u.scope_id, u.invocation_id) = (NEW.scope_id, NEW.invocation_id))
    -- A revocation's allow row commits with the pending denial it authorized.
    WHEN 'policy_mutation' THEN NEW.operation = 'grant.revoke' AND NOT EXISTS (SELECT 1 FROM v2.recovery_gate r
      WHERE r.singleton AND r.pending->>'commandId' = NEW.command_id)
    ELSE false
  END) THEN
    RAISE EXCEPTION 'policy_allow_unlinked' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END $$;
