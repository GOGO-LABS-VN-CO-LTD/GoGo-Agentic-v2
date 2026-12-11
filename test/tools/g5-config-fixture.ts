import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { OPERATION_REGISTRY, OperationSchema, type RolePolicy } from '../../src/contracts/policy.ts';
import commissionTemplate from '../../deploy/g5/templates/commission.json' with { type: 'json' };

const repo = fileURLToPath(new URL('../..', import.meta.url));
export function decisions(root: string) {
  const path = (name: string) => join(root, name);
  const { dispatch } = commissionTemplate;
  return {
    identities: {
      owner: { epoch: 2, sessionId: 'owner-session', proofFile: path('owner-proof.json'), publicKeyFile: path('owner.pub') },
      worker: { epoch: 3, sessionId: 'worker-session', proofFile: path('worker-proof.json'), publicKeyFile: path('worker.pub') },
    },
    database: {
      bootstrap: path('bootstrap.dsn'), migrator: path('migrator.dsn'), provision: path('provision.dsn'),
      control: path('control.dsn'), app: path('app.dsn'), recovery: path('recovery.dsn'), verifier: path('verifier.dsn'),
      verification: path('verification.dsn'), doctor: path('doctor.dsn'),
    },
    githubReadbackTokenFile: path('github-readback.token'),
    custody: { directory: path('journal'), witness: path('witness/head.json'), keyFile: path('journal.hmac') },
    inventory: { signature: path('inventory.sig') },
    temporal: {
      configFile: path('temporal/production.yaml'),
      persistence: { passwordFile: path('persistence.password'), probePasswordFile: path('persistence-probe.password') },
      visibility: { passwordFile: path('visibility.password'), probePasswordFile: path('visibility-probe.password') },
    },
    dispatch: {
      ...dispatch, runId: 'g5-sandbox-pilot', createdAt: '2026-12-04T00:00:00Z', grantExpiresAt: '2026-12-05T00:00:00Z',
      repository: path('GoGo-Agentic-v2-sandbox'), tenantRoot: root, worktreeRoot: path('work/worktrees'),
      baseSha: '850747dabcd0123456789abcd0123456789abcde',
      attempt: { ...dispatch.attempt, workerProofPublicKey: path('attempt-issuer.pub'), inventoryRoot: path('receipt/inventory'),
        ledgerPath: path('receipt/publish.sqlite'), hostId: 'macmini-pilot', bootId: 'b13b1653-9d96-4e98-a4a2-126ab0cd3e12',
        daemonId: 'pilot-daemon:1' },
    },
  };
}

export const generatorArgs = (input: string, destination: string) =>
  ['--import', 'tsx', 'tools/g5-config-gen.ts', input, destination];

export const generate = (input: string, destination: string) => {
  const result = spawnSync(process.execPath, generatorArgs(input, destination), {
    cwd: repo, encoding: 'utf8',
  });
  assert.ifError(result.error);
  return result;
};

export function pilotReplanFixturePolicy(rolePolicy: RolePolicy, includeTaskRevocation = false): RolePolicy {
  const generated = new Set(rolePolicy.operations.map(row => row.operationId));
  for (const operation of ['usage.append', 'grant.issue_root'] as const) {
    assert.ok(generated.has(operation), `Generated pilot policy missing ${operation}`);
  }
  const replan = OPERATION_REGISTRY.filter(row => !generated.has(row.operationId)
    && (row.operationId === 'replan.record_evidence' || row.operationId === 'replan.apply'));
  // The fixture also calls GoalIngress.status as the CLI Owner, with a planning read grant.
  const operations = rolePolicy.operations.map(row => {
    if (row.operationId === 'goal.read' && !row.purposes.includes('planning')) {
      return { ...row, purposes: [...row.purposes, 'planning'] };
    }
    if (row.operationId === 'grant.revoke' && includeTaskRevocation && !row.resourceKinds.includes('task')) {
      return OperationSchema.parse({ ...row, resourceKinds: [...row.resourceKinds, 'task'] });
    }
    return row;
  });
  return { ...rolePolicy, operations: [...operations, ...replan.map(row => OperationSchema.parse(row))] };
}
