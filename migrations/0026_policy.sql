GRANT CREATE ON SCHEMA v2 TO v2_policy;

-- Opening admission is a distinct transition. A restore or any other caller may close it.
-- The lookups stay inside the selected scope: v2_owner inherits v2_policy, and earlier
-- migrations scope the owner's definer reads the same way (0005, 0024).
CREATE POLICY admission_lookup ON v2.approvals FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
CREATE POLICY admission_lookup ON v2.plan_versions FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
CREATE POLICY admission_lookup ON v2.goals FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
GRANT SELECT ON v2.approvals, v2.plan_versions, v2.goals TO v2_policy;

CREATE FUNCTION v2.guard_goal_head_admission() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF NOT NEW.admission_open THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    RAISE EXCEPTION 'admission_head_must_start_closed' USING ERRCODE = '42501';
  END IF;
  IF (NEW.plan_id, NEW.scope_epoch) IS DISTINCT FROM (OLD.plan_id, OLD.scope_epoch) THEN
    RAISE EXCEPTION 'admission_head_binding_changed' USING ERRCODE = '42501';
  END IF;
  IF OLD.admission_open THEN
    RETURN NEW;
  END IF;
  IF v2.setting('role') IS DISTINCT FROM 'service' OR v2.setting('channel') IS DISTINCT FROM 'worker'
      OR v2.owned(OLD.scope_id, 'command') IS NOT TRUE THEN
    RAISE EXCEPTION 'admission_worker_required' USING ERRCODE = '42501';
  END IF;
  IF OLD.workflow_lineage IS NULL OR OLD.workflow_token IS NULL
      OR (v2.setting('order_lineage'), v2.setting('order_sequence'), v2.setting('order_token'))
         IS DISTINCT FROM (OLD.workflow_lineage::text, OLD.workflow_sequence::text, OLD.workflow_token::text)
      OR OLD.sequence <> OLD.workflow_sequence OR OLD.workflow_fenced OR OLD.recovery_readback IS NOT NULL
      OR NOT OLD.workflow_approval_requested THEN
    RAISE EXCEPTION 'workflow_order_required' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (
    SELECT 1
    FROM (
      SELECT body, plan_digest FROM v2.approvals
      WHERE (scope_id, goal_id, plan_id) = (OLD.scope_id, OLD.goal_id, OLD.plan_id)
        AND task_id IS NULL AND body->>'decision' IN ('approve', 'reject')
      ORDER BY decision_sequence DESC LIMIT 1
    ) a
    JOIN v2.plan_versions p ON (p.scope_id, p.goal_id, p.plan_id, p.digest)
      = (OLD.scope_id, OLD.goal_id, OLD.plan_id, a.plan_digest)
    JOIN v2.goals goal ON (goal.scope_id, goal.goal_id) = (OLD.scope_id, OLD.goal_id)
    JOIN v2.grants g ON g.scope_id = OLD.scope_id
      AND (g.grant_id::text, g.revision::text, g.revoke_epoch::text) =
        (a.body#>>'{authorization,grantId}', a.body#>>'{authorization,revision}', a.body#>>'{authorization,revokeEpoch}')
    WHERE a.body->>'decision' = 'approve' AND a.body->>'scopeEpoch' = OLD.scope_epoch::text
      AND p.body->>'approvalCapabilityId' IS NOT NULL
      AND (a.body#>>'{owner,actorId}', a.body#>>'{owner,principalId}') = (goal.owner_actor, goal.owner_id)
      AND v2.control_grant(OLD.scope_id, g.grant_id, g.revision, g.revoke_epoch, goal.owner_actor, goal.owner_id,
        'approval', OLD.plan_id, 'approve', g.purpose, p.body->>'approvalCapabilityId', g.policy_version,
        OLD.goal_id, OLD.plan_id, NULL)
  ) THEN
    RAISE EXCEPTION 'current_owner_approval_required' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;

ALTER FUNCTION v2.guard_goal_head_admission() OWNER TO v2_policy;
CREATE TRIGGER goal_head_admission_guard BEFORE INSERT OR UPDATE ON v2.goal_heads
  FOR EACH ROW EXECUTE FUNCTION v2.guard_goal_head_admission();

CREATE TABLE v2.deployment (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  environment_id v2.id NOT NULL,
  policy_digest v2.digest NOT NULL
);
ALTER TABLE v2.deployment ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.deployment FORCE ROW LEVEL SECURITY;
CREATE POLICY deployment_lookup ON v2.deployment FOR SELECT TO v2_policy USING (true);
CREATE POLICY deployment_provision ON v2.deployment TO v2_provision USING (true) WITH CHECK (true);
GRANT SELECT ON v2.deployment TO v2_policy;
GRANT SELECT, INSERT, UPDATE (environment_id, policy_digest) ON v2.deployment TO v2_provision;
CREATE TRIGGER guard_policy_change BEFORE INSERT OR UPDATE OR DELETE ON v2.deployment
  FOR EACH STATEMENT EXECUTE FUNCTION v2.lock_policy_change();

CREATE OR REPLACE FUNCTION v2.binding(privilege text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM v2.memberships m CROSS JOIN v2.recovery_gate r CROSS JOIN v2.deployment d
    WHERE m.scope_id = v2.selected_scope() AND m.active
      AND m.actor_id = v2.setting('actor') AND m.principal_id = v2.setting('principal')
      AND m.role = v2.setting('role') AND m.epoch::text = v2.setting('epoch')
      AND v2.setting('purpose') = ANY(m.purposes) AND privilege = ANY(m.privileges)
      AND r.is_open AND r.watermark::text = v2.setting('watermark') AND r.head = v2.setting('head')
      AND d.environment_id = v2.setting('environment') AND d.policy_digest = v2.setting('policy')
  )
$$;

CREATE TABLE v2.identity_bindings (
  channel text NOT NULL CHECK (channel IN ('cli', 'api', 'gogo_telegram', 'worker')),
  external_digest v2.digest NOT NULL,
  actor_id v2.id NOT NULL,
  scope_id text NOT NULL,
  principal_id v2.id NOT NULL,
  epoch v2.counter NOT NULL,
  active boolean NOT NULL,
  named_by v2.id,
  PRIMARY KEY (channel, external_digest, scope_id, principal_id),
  UNIQUE (channel, external_digest, scope_id),
  FOREIGN KEY (scope_id, principal_id, actor_id) REFERENCES v2.memberships(scope_id, principal_id, actor_id)
);
ALTER TABLE v2.identity_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.identity_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY identity_lookup ON v2.identity_bindings FOR SELECT TO v2_policy USING (true);
CREATE POLICY identity_provision ON v2.identity_bindings TO v2_provision USING (true) WITH CHECK (true);
CREATE POLICY identity_writer ON v2.identity_bindings FOR INSERT TO v2_owner WITH CHECK (true);
GRANT SELECT ON v2.identity_bindings TO v2_policy;
GRANT SELECT, INSERT, UPDATE (active, epoch) ON v2.identity_bindings TO v2_provision;
CREATE TRIGGER guard_policy_change BEFORE INSERT OR UPDATE OR DELETE ON v2.identity_bindings
  FOR EACH STATEMENT EXECUTE FUNCTION v2.lock_policy_change();

CREATE FUNCTION v2.resolve_principal(binding_channel text, external_hash text, requested_scope text)
RETURNS TABLE (scope_id text, principal_id v2.id, actor_id v2.id, role text, epoch v2.counter)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT m.scope_id, m.principal_id, m.actor_id, m.role, m.epoch
  FROM v2.identity_bindings b JOIN v2.memberships m USING (scope_id, principal_id, actor_id)
  WHERE (b.channel, b.external_digest, b.scope_id) = (binding_channel, external_hash, requested_scope)
    AND b.active AND m.active AND b.epoch = m.epoch
    AND (m.role = 'admin') = (b.named_by IS NOT NULL)
$$;
ALTER FUNCTION v2.resolve_principal(text,text,text) OWNER TO v2_policy;
GRANT EXECUTE ON FUNCTION v2.resolve_principal(text,text,text) TO v2_app;

CREATE TABLE v2.policy_decisions (
  decision_id v2.digest PRIMARY KEY,
  scope_id text NOT NULL,
  actor_id v2.id NOT NULL,
  principal_id v2.id NOT NULL,
  role text NOT NULL,
  session_id v2.id NOT NULL,
  channel text NOT NULL CHECK (channel IN ('cli', 'api', 'gogo_telegram', 'worker')),
  environment_id v2.id NOT NULL,
  operation v2.id,
  outcome text NOT NULL CHECK (outcome IN ('allow', 'deny')),
  code v2.id NOT NULL,
  policy_digest v2.digest NOT NULL,
  request_digest v2.digest,
  target_digest v2.digest,
  grant_id v2.id,
  grant_revision v2.counter,
  grant_epoch v2.counter,
  deny_watermark v2.counter NOT NULL,
  correlation_id v2.id NOT NULL,
  binding_kind text,
  goal_id v2.id,
  command_id v2.id,
  attempt_id v2.id,
  lease_id v2.id,
  lease_epoch v2.counter,
  invocation_id v2.id,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (scope_id, principal_id, actor_id) REFERENCES v2.memberships(scope_id, principal_id, actor_id),
  CHECK (num_nonnulls(grant_id, grant_revision, grant_epoch) IN (0, 3)),
  CHECK ((outcome = 'allow') = (binding_kind IS NOT NULL)),
  CHECK (outcome <> 'allow' OR num_nonnulls(operation, request_digest, target_digest) = 3),
  CHECK (CASE binding_kind
    WHEN 'command' THEN num_nonnulls(goal_id, command_id) = 2 AND num_nonnulls(attempt_id, lease_id, lease_epoch, invocation_id) = 0
    WHEN 'attempt' THEN num_nonnulls(attempt_id, lease_id, lease_epoch) = 3 AND num_nonnulls(goal_id, command_id, invocation_id) = 0
    WHEN 'invocation' THEN invocation_id IS NOT NULL AND num_nonnulls(goal_id, command_id, attempt_id, lease_id, lease_epoch) = 0
    WHEN 'policy_mutation' THEN command_id IS NOT NULL AND num_nonnulls(goal_id, attempt_id, lease_id, lease_epoch, invocation_id) = 0
    WHEN 'legacy_attempt' THEN attempt_id IS NOT NULL AND num_nonnulls(goal_id, command_id, lease_id, lease_epoch, invocation_id) = 0
    ELSE (binding_kind IS NULL OR binding_kind = 'read') AND num_nonnulls(goal_id, command_id, attempt_id, lease_id, lease_epoch, invocation_id) = 0
  END)
);
-- Reconcile may run several times for one attempt; only the dispatch receipt is unique per attempt.
CREATE UNIQUE INDEX one_policy_allow_per_attempt ON v2.policy_decisions (scope_id, attempt_id)
  WHERE outcome = 'allow' AND attempt_id IS NOT NULL AND operation IN ('effect.dispatch', 'effect.preplan_read');
CREATE UNIQUE INDEX one_policy_allow_per_command ON v2.policy_decisions (scope_id, command_id)
  WHERE outcome = 'allow' AND binding_kind = 'command';
CREATE UNIQUE INDEX one_policy_allow_per_invocation ON v2.policy_decisions (scope_id, invocation_id)
  WHERE outcome = 'allow' AND invocation_id IS NOT NULL;
CREATE UNIQUE INDEX one_policy_allow_per_mutation ON v2.policy_decisions (scope_id, command_id)
  WHERE outcome = 'allow' AND binding_kind = 'policy_mutation';

ALTER TABLE v2.policy_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.policy_decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY policy_decision_read ON v2.policy_decisions FOR SELECT TO v2_app
  USING (v2.owned(scope_id, 'goal_read') AND v2.setting('role') IN ('owner', 'admin'));
CREATE POLICY policy_decision_append ON v2.policy_decisions FOR INSERT TO v2_owner WITH CHECK (true);
GRANT SELECT ON v2.policy_decisions TO v2_app;

CREATE POLICY policy_allow_lookup ON v2.inbox FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
CREATE POLICY policy_allow_lookup ON v2.delivery_attempts FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
CREATE POLICY policy_allow_lookup ON v2.usage_reservations FOR SELECT TO v2_policy USING (scope_id = v2.selected_scope());
GRANT SELECT ON v2.inbox, v2.delivery_attempts, v2.usage_reservations TO v2_policy;

CREATE FUNCTION v2.check_policy_allow_link() RETURNS trigger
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
ALTER FUNCTION v2.check_policy_allow_link() OWNER TO v2_policy;
CREATE CONSTRAINT TRIGGER policy_allow_linked AFTER INSERT ON v2.policy_decisions
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.outcome = 'allow')
  EXECUTE FUNCTION v2.check_policy_allow_link();

-- Only the definer entry points can choose the outcome and binding of an appended row.
CREATE FUNCTION v2.append_policy_decision(receipt jsonb, operation text, outcome text, code text,
  binding jsonb, grant_ref jsonb) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  INSERT INTO v2.policy_decisions (decision_id, scope_id, actor_id, principal_id, role, session_id, channel,
    environment_id, operation, outcome, code, policy_digest, request_digest, target_digest,
    grant_id, grant_revision, grant_epoch, deny_watermark, correlation_id,
    binding_kind, goal_id, command_id, attempt_id, lease_id, lease_epoch, invocation_id)
  VALUES (receipt->>'decisionId', v2.selected_scope(), v2.setting('actor'), v2.setting('principal'),
    v2.setting('role'), v2.setting('session'), v2.setting('channel'), v2.setting('environment'), operation,
    outcome, code, v2.setting('policy'), receipt->>'requestDigest', receipt->>'targetDigest',
    grant_ref->>'grantId', (grant_ref->>'revision')::bigint, (grant_ref->>'revokeEpoch')::bigint,
    v2.setting('watermark')::bigint, receipt->>'correlationId', binding->>'kind', binding->>'goalId',
    binding->>'commandId', binding->>'attemptId', binding->>'leaseId', (binding->>'leaseEpoch')::bigint,
    binding->>'invocationId')
  ON CONFLICT DO NOTHING;
  IF NOT FOUND AND outcome = 'allow' THEN
    RAISE EXCEPTION 'duplicate_policy_allow' USING ERRCODE = '23505';
  END IF;
END $$;

CREATE FUNCTION v2.record_policy_denial(receipt jsonb, operation text, code text, grant_ref jsonb DEFAULT NULL)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  -- The membership FK is the only authority check here, including inactive or stale memberships.
  PERFORM v2.append_policy_decision(receipt, operation, 'deny', code, NULL, grant_ref);
END $$;

CREATE FUNCTION v2.record_policy_allow(receipt jsonb, operation text, privilege text, binding jsonb,
  grant_ref jsonb DEFAULT NULL) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE g v2.grants%ROWTYPE;
  expected text;
BEGIN
  -- Pin the receipt privilege and shape to the operation. A caller cannot
  -- describe a command as a read to omit its business-row link.
  -- PL/pgSQL ends an IF condition at its first THEN, so the nested CASE is computed first.
  expected := CASE binding->>'kind'
    WHEN 'command' THEN CASE
      WHEN operation = 'usage.append' THEN 'finance'
      WHEN operation IN ('goal.create', 'goal.control.owner', 'goal.control.worker', 'goal.control.handoff_answer',
        'plan.publish', 'plan.decide', 'plan.decide.reject', 'plan.decide.answer', 'plan.admit', 'owner_review.open',
        'owner_review.respond', 'plan.answer',
        'replan.resolve_exhaustion', 'replan.apply', 'replan.record_evidence', 'reasoning.checkpoint', 'reasoning.notice',
        'handoff.send', 'handoff.accept', 'handoff.reassign', 'handoff.complete', 'objection.close') THEN 'command'
    END
    WHEN 'attempt' THEN CASE WHEN operation IN ('effect.dispatch', 'effect.preplan_read', 'effect.reconcile') THEN 'dispatch' END
    -- A pre-0005 attempt has no lease. Only reconciliation may name it, never a dispatch.
    WHEN 'legacy_attempt' THEN CASE WHEN operation = 'effect.reconcile' THEN 'dispatch' END
    WHEN 'invocation' THEN CASE WHEN operation = 'model.dispatch' THEN 'dispatch' END
    WHEN 'read' THEN CASE
      WHEN operation IN ('goal.read', 'scope.read', 'telegram.command.goal-status') THEN 'goal_read'
      -- Telegram write commands are ingress checks; the domain command they front carries the linked receipt.
      WHEN operation IN ('telegram.command.goal-review', 'telegram.command.goal-review-node', 'telegram.command.goal-repair',
        'telegram.command.goal-end', 'telegram.command.goal-approve', 'telegram.command.goal-reject',
        'telegram.command.goal-request-changes', 'telegram.command.goal-question', 'telegram.command.goal-answer',
        'telegram.command.goal-run') THEN 'command'
      WHEN operation = 'evidence.export' THEN 'export'
      WHEN operation IN ('evidence.read', 'connector.read', 'cli.read', 'repository.read') THEN 'read'
      WHEN operation = 'agent.use' THEN 'dispatch'
    END
  END;
  IF v2.binding(privilege) IS NOT TRUE OR privilege IS DISTINCT FROM expected THEN
    RAISE EXCEPTION 'policy_allow_not_authorized' USING ERRCODE = '42501';
  END IF;
  IF binding->>'kind' = 'legacy_attempt' AND (SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(binding) key)
      IS DISTINCT FROM ARRAY['attemptId', 'kind'] THEN
    RAISE EXCEPTION 'policy_allow_not_authorized' USING ERRCODE = '42501';
  END IF;
  -- Acting as an agent role is an entitlement: it is allowed only on a live grant for that role.
  IF operation = 'agent.use' AND grant_ref IS NULL THEN
    RAISE EXCEPTION 'policy_allow_grant_invalid' USING ERRCODE = '42501';
  END IF;
  IF grant_ref IS NOT NULL THEN
    SELECT * INTO g FROM v2.grants
      WHERE (scope_id, grant_id, revision, revoke_epoch) =
        (COALESCE(grant_ref->>'scopeId', v2.selected_scope()), grant_ref->>'grantId',
          (grant_ref->>'revision')::bigint, (grant_ref->>'revokeEpoch')::bigint);
    IF NOT FOUND OR (
      (v2.owned(g.scope_id, privilege) AND v2.control_grant(g.scope_id, g.grant_id, g.revision, g.revoke_epoch,
        v2.setting('actor'), v2.setting('principal'), g.resource_kind, g.resource_id, g.action, g.purpose,
        g.capability_id, g.policy_version, g.approval_goal_id, g.approval_plan_id, g.approval_task_id))
      OR v2.evidence_grant(g.scope_id, g.grant_id, g.revision, g.revoke_epoch, g.resource_kind, g.resource_id)
    ) IS NOT TRUE THEN
      RAISE EXCEPTION 'policy_allow_grant_invalid' USING ERRCODE = '42501';
    END IF;
  END IF;
  PERFORM v2.append_policy_decision(receipt, operation, 'allow', 'allow', binding, grant_ref);
END $$;

GRANT USAGE ON SCHEMA v2 TO v2_runtime_admin;
GRANT EXECUTE ON FUNCTION v2.record_policy_denial(jsonb,text,text,jsonb) TO v2_app, v2_runtime_admin, v2_recovery;
GRANT EXECUTE ON FUNCTION v2.record_policy_allow(jsonb,text,text,jsonb,jsonb) TO v2_app;

ALTER POLICY answer_writer ON v2.owner_question_answers TO v2_runtime_admin;
REVOKE INSERT ON v2.owner_question_answers FROM v2_provision;
GRANT INSERT ON v2.owner_question_answers TO v2_runtime_admin;
REVOKE EXECUTE ON FUNCTION v2.attest_plan_critique(text,text,text,text,text,jsonb,jsonb,text,jsonb) FROM v2_provision;
GRANT EXECUTE ON FUNCTION v2.attest_plan_critique(text,text,text,text,text,jsonb,jsonb,text,jsonb) TO v2_runtime_admin;
-- The verified-answer policy uses these invoker helpers.
GRANT EXECUTE ON FUNCTION v2.owned(text,text), v2.selected_scope(), v2.scope_key(text,text,text,text),
  v2.setting(text), v2.binding(text) TO v2_runtime_admin;

-- Only the mutator's definer writes these rows. Bootstrap retains its existing policies.
ALTER TABLE v2.grants ADD COLUMN issued_policy_digest v2.digest;
CREATE POLICY policy_grant_append ON v2.grants FOR INSERT TO v2_owner WITH CHECK (issued_policy_digest IS NOT NULL);
CREATE POLICY policy_epoch_append ON v2.grant_epochs FOR INSERT TO v2_owner WITH CHECK (true);

CREATE FUNCTION v2.personal_grant_owner(g v2.grants, owner_principal text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT split_part(g.scope_id, '|', 1) <> 'personal_domain' OR EXISTS (
    SELECT 1 FROM v2.brains b WHERE b.scope_id = g.scope_id AND b.owner_id = owner_principal
      AND b.brain_id = CASE g.resource_kind
        WHEN 'brain' THEN g.resource_id
        WHEN 'source' THEN (SELECT s.brain_id FROM v2.sources s WHERE (s.scope_id, s.source_id) = (g.scope_id, g.resource_id))
        WHEN 'document' THEN (SELECT d.brain_id FROM v2.documents d WHERE (d.scope_id, d.document_id) = (g.scope_id, g.resource_id))
        WHEN 'memory' THEN (SELECT m.brain_id FROM v2.memory_identities m WHERE (m.scope_id, m.memory_id) = (g.scope_id, g.resource_id))
      END)
$$;
ALTER FUNCTION v2.personal_grant_owner(v2.grants,text) OWNER TO v2_policy;

-- This receives the stored contract body from the trusted runtime. Extract every indexed
-- field from that body so the fields checked under the fence are the ones persisted.
CREATE FUNCTION v2.policy_grant_row(grant_body jsonb) RETURNS v2.grants
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT ROW(
    v2.json_scope(grant_body#>'{capability,resource,scope}'), grant_body->>'grantId',
    (grant_body->>'revision')::bigint, (grant_body->>'revokeEpoch')::bigint, grant_body->>'policyVersion',
    v2.selected_scope(), grant_body#>>'{grantor,actorId}', grant_body#>>'{grantor,principalId}',
    v2.json_scope(grant_body->'granteeScope'), grant_body#>>'{grantee,actorId}', grant_body#>>'{grantee,principalId}',
    grant_body#>>'{parent,grantId}', (grant_body#>>'{parent,revision}')::bigint, (grant_body#>>'{parent,revokeEpoch}')::bigint,
    grant_body#>>'{capability,capabilityId}', grant_body#>>'{capability,resource,kind}', grant_body#>>'{capability,resource,resourceId}',
    grant_body#>>'{capability,action}', grant_body#>>'{capability,purpose}', (grant_body#>>'{capability,exportAllowed}')::boolean,
    (grant_body->>'delegationAllowed')::boolean, (grant_body->>'issuedAt')::timestamptz, (grant_body->>'expiresAt')::timestamptz,
    grant_body, grant_body#>>'{capability,resource,goalId}', grant_body#>>'{capability,resource,planId}',
    grant_body#>>'{capability,resource,taskId}', v2.setting('policy')
  )::v2.grants
$$;

CREATE FUNCTION v2.policy_grantee_active(g v2.grants) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.memberships m WHERE m.active
    AND (m.scope_id, m.actor_id, m.principal_id) = (g.grantee_scope, g.grantee_actor, g.grantee_principal))
$$;

CREATE FUNCTION v2.store_policy_grant(g v2.grants) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  INSERT INTO v2.grant_epochs (scope_id, grant_id, revision, revoke_epoch, policy_version)
    VALUES (g.scope_id, g.grant_id, g.revision, g.revoke_epoch, g.policy_version);
  INSERT INTO v2.grants (scope_id, grant_id, revision, revoke_epoch, policy_version,
    grantor_scope, grantor_actor, grantor_principal, grantee_scope, grantee_actor, grantee_principal,
    parent_id, parent_revision, parent_epoch, capability_id, resource_kind, resource_id,
    action, purpose, export_allowed, delegation_allowed, issued_at, expires_at, body, issued_policy_digest)
  VALUES (g.scope_id, g.grant_id, g.revision, g.revoke_epoch, g.policy_version,
    g.grantor_scope, g.grantor_actor, g.grantor_principal, g.grantee_scope, g.grantee_actor, g.grantee_principal,
    g.parent_id, g.parent_revision, g.parent_epoch, g.capability_id, g.resource_kind, g.resource_id,
    g.action, g.purpose, g.export_allowed, g.delegation_allowed, g.issued_at, g.expires_at, g.body, g.issued_policy_digest);
END $$;

CREATE FUNCTION v2.require_policy_mutation(watermark bigint, head_hash text, channels text[], owner_only boolean)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF watermark::text IS DISTINCT FROM v2.setting('watermark') OR head_hash IS DISTINCT FROM v2.setting('head')
      OR v2.setting('purpose') IS DISTINCT FROM 'access-control'
      OR (v2.setting('channel') = ANY(channels)) IS NOT TRUE
      OR (owner_only AND v2.setting('role') IS DISTINCT FROM 'owner')
      OR v2.binding('command') IS NOT TRUE THEN
    RAISE EXCEPTION 'policy_mutation_not_authorized' USING ERRCODE = '42501';
  END IF;
END $$;

CREATE FUNCTION v2.delegate_grant(child_body jsonb, watermark bigint, head_hash text, receipt jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  child v2.grants%ROWTYPE;
  parent v2.grants%ROWTYPE;
BEGIN
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  PERFORM v2.require_policy_mutation(watermark, head_hash, ARRAY['cli','api','worker'], false);

  child := v2.policy_grant_row(child_body);
  SELECT * INTO parent FROM v2.grants
    WHERE (scope_id, grant_id, revision, revoke_epoch) = (child.scope_id, child.parent_id, child.parent_revision, child.parent_epoch);
  IF NOT FOUND
      OR child_body->>'kind' IS DISTINCT FROM 'delegated'
      OR (child.grantor_scope, child.grantor_actor, child.grantor_principal)
         IS DISTINCT FROM (parent.grantee_scope, parent.grantee_actor, parent.grantee_principal)
      OR (child.grantor_actor::text, child.grantor_principal::text) IS DISTINCT FROM (v2.setting('actor'), v2.setting('principal'))
      OR (child.grantee_scope, child.policy_version, child.capability_id, child.resource_kind, child.resource_id, child.action, child.purpose,
          child.approval_goal_id, child.approval_plan_id, child.approval_task_id)
         IS DISTINCT FROM (parent.grantee_scope, parent.policy_version, parent.capability_id, parent.resource_kind, parent.resource_id,
           parent.action, parent.purpose, parent.approval_goal_id, parent.approval_plan_id, parent.approval_task_id)
      OR child.resource_kind NOT IN ('agent','task','tool','brain','source','document','memory')
      OR NOT parent.delegation_allowed OR (child.export_allowed AND NOT parent.export_allowed)
      OR child.issued_at < parent.issued_at OR child.issued_at > statement_timestamp()
      OR child.expires_at <= statement_timestamp() OR child.expires_at > parent.expires_at
      OR NOT v2.policy_grantee_active(child)
      OR NOT v2.live_grant(parent.scope_id, parent.grant_id, parent.revision, parent.revoke_epoch,
        child.grantor_actor, child.grantor_principal, child.grantor_scope, parent.resource_kind, parent.resource_id,
        parent.action, parent.purpose, parent.capability_id, parent.policy_version,
        parent.approval_goal_id, parent.approval_plan_id, parent.approval_task_id) THEN
    RAISE EXCEPTION 'delegation_not_attenuated' USING ERRCODE = '42501';
  END IF;

  -- Three delegation edges at most, including the one about to be inserted.
  IF NOT EXISTS (
    WITH RECURSIVE ancestors AS (
      SELECT parent.parent_id AS parent_id, parent.parent_revision AS parent_revision, parent.parent_epoch AS parent_epoch, 1 AS depth
      UNION ALL
      SELECT g.parent_id, g.parent_revision, g.parent_epoch, a.depth + 1 FROM ancestors a JOIN v2.grants g
        ON (g.scope_id, g.grant_id, g.revision, g.revoke_epoch) = (child.scope_id, a.parent_id, a.parent_revision, a.parent_epoch)
      WHERE a.depth < 3
    )
    SELECT 1 FROM ancestors WHERE parent_id IS NULL
  ) THEN
    RAISE EXCEPTION 'delegation_depth_exceeded' USING ERRCODE = '42501';
  END IF;

  PERFORM v2.store_policy_grant(child);
  PERFORM v2.append_policy_decision(receipt, 'grant.delegate', 'allow', 'allow',
    jsonb_build_object('kind', 'policy_mutation', 'commandId', receipt->>'commandId'), child_body);
END $$;

CREATE FUNCTION v2.issue_root_grant(grant_body jsonb, watermark bigint, head_hash text, receipt jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE g v2.grants%ROWTYPE;
BEGIN
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  PERFORM v2.require_policy_mutation(watermark, head_hash, ARRAY['cli','api'], true);

  g := v2.policy_grant_row(grant_body);
  IF grant_body->>'kind' IS DISTINCT FROM 'direct' OR grant_body->>'parent' IS NOT NULL
      OR (g.scope_id, g.grantor_actor::text, g.grantor_principal::text)
         IS DISTINCT FROM (g.grantor_scope, v2.setting('actor'), v2.setting('principal'))
      OR g.resource_kind NOT IN ('agent','task','tool','brain','source','document','memory','repository','approval')
      OR g.issued_at > statement_timestamp() OR g.expires_at <= statement_timestamp()
      OR NOT v2.policy_grantee_active(g) OR v2.personal_grant_owner(g, g.grantor_principal) IS NOT TRUE THEN
    RAISE EXCEPTION 'root_grant_not_authorized' USING ERRCODE = '42501';
  END IF;

  PERFORM v2.store_policy_grant(g);
  PERFORM v2.append_policy_decision(receipt, 'grant.issue_root', 'allow', 'allow',
    jsonb_build_object('kind', 'policy_mutation', 'commandId', receipt->>'commandId'), grant_body);
END $$;

CREATE FUNCTION v2.bind_identity(binding_body jsonb, owner_decision text, watermark bigint, head_hash text, receipt jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE target_role text;
BEGIN
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  PERFORM v2.require_policy_mutation(watermark, head_hash, ARRAY['cli','api'], true);

  IF binding_body->>'scopeId' IS DISTINCT FROM v2.selected_scope() THEN
    RAISE EXCEPTION 'identity_binding_not_authorized' USING ERRCODE = '42501';
  END IF;
  SELECT m.role INTO target_role FROM v2.memberships m
    WHERE (m.scope_id, m.actor_id::text, m.principal_id::text, m.epoch::text) =
      (v2.selected_scope(), binding_body->>'actorId', binding_body->>'principalId', binding_body->>'epoch') AND m.active;
  IF NOT FOUND OR (target_role = 'admin') <> (owner_decision IS NOT NULL)
      OR (binding_body->>'namedBy' IS NOT NULL AND binding_body->>'namedBy' IS DISTINCT FROM owner_decision) THEN
    RAISE EXCEPTION 'identity_binding_not_authorized' USING ERRCODE = '42501';
  END IF;

  INSERT INTO v2.identity_bindings (channel, external_digest, actor_id, scope_id, principal_id, epoch, active, named_by)
  VALUES (binding_body->>'channel', binding_body->>'externalDigest', binding_body->>'actorId', v2.selected_scope(),
    binding_body->>'principalId', (binding_body->>'epoch')::bigint, (binding_body->>'active')::boolean, owner_decision)
  ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ambiguous_legacy_grant' USING ERRCODE = '23505';
  END IF;
  PERFORM v2.append_policy_decision(receipt, 'identity.bind', 'allow', 'allow',
    jsonb_build_object('kind', 'policy_mutation', 'commandId', receipt->>'commandId'), NULL);
END $$;

CREATE FUNCTION v2.revoke_authorized(row_scope text, grant_key text, grant_revision bigint, grant_epoch bigint,
  actor text, principal text, member_epoch bigint, policy_hash text, environment text, caller_channel text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT (caller_channel IN ('cli','api','worker')) IS TRUE AND EXISTS (
    SELECT 1 FROM v2.deployment d
    JOIN v2.grants g ON (g.scope_id, g.grant_id, g.revision, g.revoke_epoch) = (row_scope, grant_key, grant_revision, grant_epoch)
    JOIN v2.memberships m ON (m.scope_id, m.actor_id, m.principal_id, m.epoch) = (row_scope, actor, principal, member_epoch)
    WHERE (d.policy_digest, d.environment_id) = (policy_hash, environment)
      AND m.active AND 'command' = ANY(m.privileges) AND 'access-control' = ANY(m.purposes)
      AND ((g.grantor_scope, g.grantor_actor, g.grantor_principal) = (m.scope_id, m.actor_id, m.principal_id)
        OR (m.role = 'owner' AND (split_part(row_scope, '|', 1) <> 'personal_domain' OR v2.personal_grant_owner(g, m.principal_id))))
  )
$$;
ALTER FUNCTION v2.revoke_authorized(text,text,bigint,bigint,text,text,bigint,text,text,text) OWNER TO v2_policy;

-- The only writer of a grant.revoke allow row. Recovery.apply calls it in the gate-locked transaction
-- that sets `pending`; the recovery connection binds no tenant settings, so every receipt field is an
-- argument checked here. The check and the receipt cannot be separated.
CREATE FUNCTION v2.authorize_revocation(row_scope text, grant_key text, grant_revision bigint, grant_epoch bigint,
  actor text, principal text, member_epoch bigint, policy_hash text, environment text, caller_channel text,
  session text, receipt jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  gate v2.recovery_gate%ROWTYPE;
  member_role text;
BEGIN
  SELECT * INTO gate FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  IF v2.revoke_authorized(row_scope, grant_key, grant_revision, grant_epoch, actor, principal, member_epoch,
      policy_hash, environment, caller_channel) IS NOT TRUE THEN
    RAISE EXCEPTION 'revoke_not_authorized' USING ERRCODE = '42501';
  END IF;
  SELECT m.role INTO member_role FROM v2.memberships m
    WHERE (m.scope_id, m.actor_id, m.principal_id, m.epoch) = (row_scope, actor, principal, member_epoch);
  INSERT INTO v2.policy_decisions (decision_id, scope_id, actor_id, principal_id, role, session_id, channel,
    environment_id, operation, outcome, code, policy_digest, request_digest, target_digest,
    grant_id, grant_revision, grant_epoch, deny_watermark, correlation_id, binding_kind, command_id)
  VALUES (receipt->>'decisionId', row_scope, actor, principal, member_role, session, caller_channel, environment,
    'grant.revoke', 'allow', 'allow', policy_hash, receipt->>'requestDigest', receipt->>'targetDigest',
    grant_key, grant_revision, grant_epoch, gate.watermark, receipt->>'correlationId', 'policy_mutation',
    receipt->>'commandId')
  ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'duplicate_policy_allow' USING ERRCODE = '23505';
  END IF;
  RETURN true;
END $$;

REVOKE EXECUTE ON FUNCTION v2.guard_goal_head_admission(), v2.resolve_principal(text,text,text),
  v2.check_policy_allow_link(), v2.append_policy_decision(jsonb,text,text,text,jsonb,jsonb),
  v2.record_policy_denial(jsonb,text,text,jsonb), v2.record_policy_allow(jsonb,text,text,jsonb,jsonb),
  v2.personal_grant_owner(v2.grants,text), v2.policy_grant_row(jsonb), v2.policy_grantee_active(v2.grants),
  v2.store_policy_grant(v2.grants), v2.require_policy_mutation(bigint,text,text[],boolean),
  v2.delegate_grant(jsonb,bigint,text,jsonb), v2.issue_root_grant(jsonb,bigint,text,jsonb),
  v2.bind_identity(jsonb,text,bigint,text,jsonb), v2.revoke_authorized(text,text,bigint,bigint,text,text,bigint,text,text,text),
  v2.authorize_revocation(text,text,bigint,bigint,text,text,bigint,text,text,text,text,jsonb) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION v2.delegate_grant(jsonb,bigint,text,jsonb), v2.issue_root_grant(jsonb,bigint,text,jsonb),
  v2.bind_identity(jsonb,text,bigint,text,jsonb) TO v2_runtime_admin;
GRANT EXECUTE ON FUNCTION v2.authorize_revocation(text,text,bigint,bigint,text,text,bigint,text,text,text,text,jsonb) TO v2_recovery;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
