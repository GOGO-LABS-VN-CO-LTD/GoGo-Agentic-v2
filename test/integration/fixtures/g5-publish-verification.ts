import type { ExecutionRequest } from '../../../src/contracts/execution.ts';
import { scopeKey, type Sql } from '../../../src/persistence/postgres.ts';

// Publication fixtures unrelated to verification start with verifier evidence for the prepared delivery.
export async function seedPublishVerification(sql: Sql, request: ExecutionRequest) {
  const path = request.path;
  await sql.query(`INSERT INTO v2.g5_verification_receipts
    (scope_id,goal_id,plan_id,task_id,run_id,check_id,exact_revision,body)
    SELECT d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,spec->>'verificationCheckId',d.body->>'sha',
      jsonb_build_object('path',$8::jsonb,'verificationCheckId',spec->>'verificationCheckId',
        'exactRevision',d.body->>'sha','result','pass')
    FROM v2.delivery_attempts d JOIN v2.plan_versions p USING (scope_id,goal_id,plan_id),
      LATERAL jsonb_array_elements(p.body->'tasks') task,
      LATERAL jsonb_array_elements(task->'dod') spec
    WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.attempt_id)=($1,$2,$3,$4,$5,$6)
      AND p.digest=$7 AND task#>>'{path,taskId}'=d.task_id AND d.body->>'kind'='g5_publish'
    ON CONFLICT DO NOTHING`,
  [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId,
    request.attemptId, request.planDigest, path]);
}
