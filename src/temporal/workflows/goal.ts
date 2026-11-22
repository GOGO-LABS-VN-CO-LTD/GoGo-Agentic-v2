import { runGoal } from './goal-driver.ts';
import type { GoalStart } from './goal-driver.ts';

export function goalWorkflow(start: GoalStart): Promise<void> {
  return runGoal(start);
}
