// #576 B1 F-05 4b: what the parent hands a reasoning-worker process (brain-f05-worker.ts) and what that process writes
// back. The config is a 0600 file in the run's private directory; observations are JSON lines the child appends with
// appendFileSync (durable before the next statement), so a killed worker's evidence survives it. Nothing here carries a
// native credential or JWT: the worker reaches both only through the broker and ingress sockets.
import { appendFileSync, readFileSync } from 'node:fs';
import { z } from 'zod';

export const f05ControlQueue = 'f05-qualification-control';
export const f05WorkflowIdentity = 'f05-workflow-worker';
export const f05BuildId = 'f05-qualification';

const pem = z.string().min(1);
const subject = z.strictObject({ actorId: z.string().min(1), principalId: z.string().min(1) });
const grantRef = z.strictObject({ grantId: z.string().min(1), revision: z.number().int(), revokeEpoch: z.number().int() });

export const F05WorkerConfigSchema = z.strictObject({
  identity: z.string().min(1),
  address: z.string().min(1),
  namespace: z.string().min(1),
  appDb: z.string().min(1),
  adminDb: z.string().min(1),
  journal: z.strictObject({ directory: z.string().min(1), witness: z.string().min(1), key: z.string().regex(/^[0-9a-f]{64}$/) }),
  keys: z.strictObject({ goal: z.string().regex(/^[0-9a-f]{64}$/), company: z.string().regex(/^[0-9a-f]{64}$/) }),
  keyId: z.string().min(1),
  window: z.string().min(1),
  observations: z.string().min(1),
  home: z.string().min(1),
  broker: z.strictObject({ ca: pem, caFingerprint: z.string().min(1), cert: pem, key: pem, path: z.string().min(1), brokerUri: z.string().min(1) }),
  ingress: z.strictObject({ ca: pem, caFingerprint: z.string().min(1), cert: pem, key: pem, path: z.string().min(1), ingressUri: z.string().min(1) }),
  route: z.strictObject({ pin: z.record(z.string(), z.unknown()), imageDigest: z.string().min(1), audience: z.string().min(1) }),
  deadlineMs: z.number().int().positive(),
  inventoryDigest: z.string().min(1),
  service: subject,
  goals: z.record(z.string(), z.strictObject({ reader: subject })),
  grants: z.record(z.string(), grantRef),
  requirement: z.string().min(1),
  hold: z.strictObject({ goalId: z.string().min(1) }).nullable(),
});
export type F05WorkerConfig = z.infer<typeof F05WorkerConfigSchema>;

/** The grant lookup key both sides compute: principal, operation and the exact resource (scope as its storage key). */
export const f05GrantKey = (principalId: string, operation: string, resource: Readonly<{ kind: string; resourceId: string }>,
  scopeId: string) => [principalId, operation, resource.kind, resource.resourceId, scopeId].join('\u0000');

export const F05ObservationSchema = z.object({
  ev: z.string(), identity: z.string(), at: z.number(), goalId: z.string().optional(), workflowId: z.string().optional(),
  runId: z.string().optional(), activityId: z.string().optional(), attempt: z.number().optional(),
}).passthrough();
export type F05Observation = z.infer<typeof F05ObservationSchema>;

export function appendObservation(file: string, observation: F05Observation) {
  appendFileSync(file, JSON.stringify(observation) + '\n', { mode: 0o600 });
}

export function readObservations(file: string): F05Observation[] {
  let text = '';
  try { text = readFileSync(file, 'utf8'); } catch { return []; }
  return text.split('\n').filter(Boolean).map(line => F05ObservationSchema.parse(JSON.parse(line)));
}

/** Parent -> worker control over IPC: release the parked final reauthorization of one Goal. */
export type F05WorkerCommand = { kind: 'release'; goalId: string };
