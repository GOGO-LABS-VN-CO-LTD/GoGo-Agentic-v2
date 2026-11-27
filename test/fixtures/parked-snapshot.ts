import type { GoalPath } from '../../src/contracts/scope.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import type { Incident, Snapshot } from '../../src/temporal/workflows/protocol.ts';

export const parkedIncident = { incidentId: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2', parkGeneration: 1 };

// A failed initial poll opens a hard incident. Failure to persist its hold parks the workflow for redrive.
export function parkedSnapshot(environmentId: string, path: GoalPath, parkGeneration = parkedIncident.parkGeneration): Snapshot {
  const ref = { goal: workflowKey(environmentId, path), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const incident: Incident = { id: parkedIncident.incidentId, generation: 1, mode: 'hard', reason: 'GOAL_INVALID_INPUT',
    operation: 'poll', hold: false, notice: null };
  return { ...ref, reasoningQueue: workflowQueues(environmentId, path.scope).reasoning, cursor: { sequence: 0, token: null },
    phase: 'intake', wait: null, admission: false, reasoning: false, pausedFrom: null, fence: true, pending: null, wake: 0,
    recovery: { kind: 'Parked', action: 'redrive', operation: { kind: 'hold', ref, incident }, incident,
      generation: 1, parkGeneration, failure: { kind: 'permanent', reason: incident.reason } } };
}
