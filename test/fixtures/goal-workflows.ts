import { runGoal } from '../../src/temporal/workflows/goal-driver.ts';
import type { GoalStart } from '../../src/temporal/workflows/goal-driver.ts';
import type { WorkflowTestTiming } from '../../src/temporal/workflows/timing.ts';

export { goalWorkflow } from '../../src/temporal/workflows/goal.ts';

export function testGoalWorkflow(start: GoalStart & { testTiming: WorkflowTestTiming }): Promise<void> {
  return runGoal(start, start.testTiming);
}
