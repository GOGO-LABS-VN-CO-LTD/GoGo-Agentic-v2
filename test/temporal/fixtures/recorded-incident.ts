import type { Incident, Pending, Snapshot } from '../../../src/temporal/workflows/protocol.ts';

export const stop = { kind: 'event', sequence: 2, fingerprint: 'f'.repeat(64), control: { kind: 'stop' } } satisfies Pending;
export const base: Snapshot = { goal: 'a'.repeat(64), lineage: null, reasoningQueue: '', wake: 0, fence: false,
  phase: 'intake', wait: null, pausedFrom: null, reasoning: false, admission: false, pending: null,
  cursor: { sequence: 1, token: 'a'.repeat(64) }, recovery: { kind: 'Active', generation: 0, parkGeneration: 0 } };

export function recordedIncidentSnapshot(operation: 'lookup' | 'cleanup', reasoningQueue: string) {
  const ref = { goal: base.goal, lineage: '81390427-596c-409a-bc44-1677aa9afaf9' };
  const turn = { trigger: base.cursor, generation: 1, incidentId: '01d8b2e5-3ab6-4994-864f-f71852905538' };
  const incident: Incident = { id: turn.incidentId, generation: 2, operation: 'commit', mode: 'hard',
    reason: 'GOAL_SCHEMA_MISMATCH', hold: true, notice: turn.incidentId, turn };
  return { ...base, ...ref, reasoningQueue, pending: stop,
    recovery: { kind: 'Active', generation: 2, parkGeneration: 0, incident,
      ...(operation === 'cleanup' ? { cleanup: { anchor: { ref, cursor: base.cursor }, turn } } : {}),
    } } satisfies Snapshot;
}
