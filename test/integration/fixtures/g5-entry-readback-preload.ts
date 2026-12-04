import assert from 'node:assert/strict';
import { emptyGoalIntake } from '../../fixtures/goal-artifacts.ts';
import { configurePilotDispatch } from '../../../tools/g5-pilot-dispatch.ts';

const unexpected = () => assert.fail('Reconcile must use the persisted attempt');
configurePilotDispatch({
  grant: unexpected,
  intake: emptyGoalIntake,
  authority: { approvalGrant: unexpected, reviewExecution: unexpected, resolvePlanDigests: unexpected },
  planCandidate: unexpected,
  validateCandidate: unexpected,
  attestPlan: unexpected,
  notifyWorkflow: unexpected,
});
