import { runGoal } from './goal-driver.ts';

export function goalWorkflow(start: unknown): Promise<void> {
  return runGoal(start);
}
