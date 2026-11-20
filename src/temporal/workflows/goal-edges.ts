import type { Goal } from '../../contracts/domain.ts';

// Shared by the deterministic workflow and the G1 contract validator.
export const goalEdges: Record<Goal['phase'], readonly Goal['phase'][]> = {
  intake: ['reasoning', 'awaiting_approval', 'waiting_input', 'paused', 'cancelling'], reasoning: ['waiting_input', 'planning', 'replanning', 'paused', 'cancelling'],
  waiting_input: ['reasoning', 'executing', 'replanning', 'paused', 'cancelling'],
  planning: ['reasoning', 'critiquing', 'awaiting_approval', 'waiting_input', 'replanning', 'paused', 'cancelling'],
  critiquing: ['planning', 'awaiting_approval', 'waiting_input', 'replanning', 'paused', 'cancelling'],
  awaiting_approval: ['executing', 'replanning', 'waiting_input', 'paused', 'cancelling'],
  executing: ['verifying', 'waiting_input', 'replanning', 'paused', 'cancelling', 'abandoned'],
  verifying: ['executing', 'completed', 'replanning', 'waiting_input', 'paused', 'cancelling', 'abandoned'],
  replanning: ['reasoning', 'awaiting_approval', 'critiquing', 'executing', 'waiting_input', 'paused', 'cancelling'],
  paused: ['intake', 'reasoning', 'waiting_input', 'planning', 'critiquing', 'awaiting_approval', 'executing', 'verifying', 'replanning', 'cancelling', 'abandoned'],
  cancelling: ['cancelled', 'abandoned'], cancelled: [], completed: [], abandoned: [],
};
