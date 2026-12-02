import { deny } from '../contracts/scope.ts';
import type { GoalCliDeployment } from './goal-config.ts';

// The managed release supplies its own runtime module.
export default function load(): GoalCliDeployment | Promise<GoalCliDeployment> {
  return deny('goal_cli_host_unavailable');
}
