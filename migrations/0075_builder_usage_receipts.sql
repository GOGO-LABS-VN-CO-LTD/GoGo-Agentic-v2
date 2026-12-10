-- Builder reservations and settlements have separate receipts for the same invocation.
-- Keep model-dispatch uniqueness and the existing command-bound usage writer.
DROP INDEX v2.one_policy_allow_per_invocation;
CREATE UNIQUE INDEX one_policy_allow_per_invocation ON v2.policy_decisions (scope_id, invocation_id)
  WHERE outcome = 'allow' AND invocation_id IS NOT NULL AND operation <> 'usage.append';
CREATE UNIQUE INDEX one_policy_allow_per_usage_record ON v2.policy_decisions (scope_id, invocation_id, correlation_id)
  WHERE outcome = 'allow' AND binding_kind = 'invocation' AND operation = 'usage.append';

CREATE OR REPLACE FUNCTION v2.record_policy_allow(receipt jsonb, operation text, privilege text, binding jsonb,
  grant_ref jsonb DEFAULT NULL) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE g v2.grants%ROWTYPE;
  expected text;
  req jsonb;
  target jsonb;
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
        'replan.resolve_exhaustion', 'replan.apply', 'replan.record_evidence', 'replan.record_owner_evidence',
        'reasoning.checkpoint', 'reasoning.notice',
        'handoff.send', 'handoff.accept', 'handoff.reassign', 'handoff.complete', 'objection.close') THEN 'command'
    END
    WHEN 'attempt' THEN CASE WHEN operation IN ('effect.dispatch', 'effect.preplan_read', 'effect.reconcile') THEN 'dispatch' END
    -- A pre-0005 attempt has no lease. Only reconciliation may name it, never a dispatch.
    WHEN 'legacy_attempt' THEN CASE WHEN operation = 'effect.reconcile' THEN 'dispatch' END
    WHEN 'invocation' THEN CASE
      WHEN operation = 'model.dispatch' THEN 'dispatch'
      WHEN operation = 'usage.append' THEN 'finance'
    END
    WHEN 'read' THEN CASE
      WHEN operation IN ('goal.read', 'scope.read', 'telegram.command.goal-status') THEN 'goal_read'
      -- Telegram write commands are ingress checks; the domain command they front carries the linked receipt.
      WHEN operation IN ('telegram.command.goal-review', 'telegram.command.goal-review-node', 'telegram.command.goal-repair',
        'telegram.command.goal-end', 'telegram.command.goal-approve', 'telegram.command.goal-reject',
        'telegram.command.goal-request-changes', 'telegram.command.goal-question', 'telegram.command.goal-answer',
        'telegram.command.goal-run') THEN 'command'
      WHEN operation = 'goal.redrive' THEN 'command'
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
  -- These operations require a live grant supplied by the caller.
  IF operation IN ('agent.use', 'goal.redrive', 'replan.record_owner_evidence') AND grant_ref IS NULL THEN
    RAISE EXCEPTION 'policy_allow_grant_invalid' USING ERRCODE = '42501';
  END IF;
  IF operation = 'usage.append' AND binding->>'kind' = 'invocation' THEN
    req := (receipt->>'requestBytes')::jsonb;
    target := (receipt->>'targetBytes')::jsonb;
    IF (encode(sha256(convert_to(receipt->>'requestBytes', 'UTF8')), 'hex') = receipt->>'requestDigest'
        AND encode(sha256(convert_to(receipt->>'targetBytes', 'UTF8')), 'hex') = receipt->>'targetDigest'
        AND req->'resource' = target AND req->>'operation' = operation
        AND req->>'correlationId' = receipt->>'correlationId' AND req->'grant' = (grant_ref - 'scopeId')
        AND v2.json_scope(target->'scope') = v2.selected_scope()
        AND grant_ref->>'scopeId' = v2.selected_scope()
        AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker'
        AND req->>'purpose' = 'metering' AND v2.setting('purpose') = 'metering'
        AND EXISTS (SELECT 1 FROM v2.policy_caller_grants(v2.selected_scope(), grant_ref->>'grantId',
          (grant_ref->>'revision')::bigint, (grant_ref->>'revokeEpoch')::bigint,
          target->>'kind', target->>'resourceId', 'usage.append') AS candidate
          WHERE candidate.body->>'grantId' = grant_ref->>'grantId'
            AND candidate.body#>'{capability,resource}' = target)
      ) IS NOT TRUE THEN
      RAISE EXCEPTION 'policy_allow_grant_invalid' USING ERRCODE = '42501';
    END IF;
  ELSIF operation IN ('goal.redrive', 'replan.record_owner_evidence') THEN
    -- Check the preimages of both persisted digests before resolving the exact requested grant.
    req := (receipt->>'requestBytes')::jsonb;
    target := (receipt->>'targetBytes')::jsonb;
    IF (encode(sha256(convert_to(receipt->>'requestBytes', 'UTF8')), 'hex') = receipt->>'requestDigest'
        AND encode(sha256(convert_to(receipt->>'targetBytes', 'UTF8')), 'hex') = receipt->>'targetDigest'
        AND req->'resource' = target AND req->>'operation' = operation
        AND req->>'correlationId' = receipt->>'correlationId' AND req->'grant' = (grant_ref - 'scopeId')
        AND v2.json_scope(target->'scope') = v2.selected_scope()
        AND COALESCE(grant_ref->>'scopeId', v2.selected_scope()) = v2.selected_scope()
        AND v2.setting('role') = 'owner'
        AND (v2.setting('channel') = 'cli' OR (operation = 'replan.record_owner_evidence'
          AND v2.setting('channel') IN ('api', 'gogo_telegram')))
        AND req->>'purpose' = v2.setting('purpose')
        AND req->>'purpose' = CASE WHEN operation = 'goal.redrive' THEN 'execution' ELSE 'planning' END
        AND EXISTS (SELECT 1 FROM v2.policy_caller_grants(v2.selected_scope(), grant_ref->>'grantId',
          (grant_ref->>'revision')::bigint, (grant_ref->>'revokeEpoch')::bigint,
          target->>'kind', target->>'resourceId', operation) AS candidate
          WHERE candidate.body->>'grantId' = grant_ref->>'grantId'
            AND candidate.body#>'{capability,resource}' = target)
        AND EXISTS (SELECT 1 FROM v2.goals goal
          WHERE (goal.scope_id, goal.owner_actor, goal.owner_id) =
            (v2.selected_scope(), v2.setting('actor'), v2.setting('principal'))
            AND goal.body->>'environmentId' = v2.setting('environment')
            AND ((operation = 'goal.redrive' AND goal.goal_id = target->>'resourceId')
              OR (operation = 'replan.record_owner_evidence' AND goal.goal_id = binding->>'goalId'
                AND EXISTS (SELECT 1 FROM v2.plan_versions p WHERE (p.scope_id,p.goal_id,p.plan_id) =
                  (goal.scope_id,goal.goal_id,target->>'resourceId')))))
      ) IS NOT TRUE THEN
      RAISE EXCEPTION 'policy_allow_grant_invalid' USING ERRCODE = '42501';
    END IF;
  ELSIF grant_ref IS NOT NULL THEN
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
