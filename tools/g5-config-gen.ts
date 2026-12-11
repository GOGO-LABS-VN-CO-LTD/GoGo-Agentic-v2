import { execFileSync } from 'node:child_process';
import { mkdtemp, open, readFile, rm } from 'node:fs/promises';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { z } from 'zod';
import commissionTemplate from '../deploy/g5/templates/commission.json' with { type: 'json' };
import doctorTemplate from '../deploy/g5/templates/doctor.json' with { type: 'json' };
import { OPERATION_REGISTRY, rolePolicyDigest } from '../src/contracts/policy.ts';
import type { Operation, OperationId, RolePolicy } from '../src/contracts/policy.ts';
import { id, revision } from '../src/contracts/scope.ts';
import { encodeBrainInventory } from '../src/persistence/brain-inventory-verifier.ts';
import { configSchema } from './g5-pilot.ts';
import { pilotDispatchSchema } from './g5-pilot-dispatch.ts';

const absolutePath = z.string().refine(path => isAbsolute(path) && !path.includes('\0'), 'Expected an absolute path');
const identity = z.strictObject({ epoch: revision, sessionId: id, proofFile: absolutePath, publicKeyFile: absolutePath });
const passwords = z.strictObject({ passwordFile: absolutePath, probePasswordFile: absolutePath });
const decisionsSchema = z.strictObject({
  policyProfile: z.literal('telegram-v3').optional(),
  identities: z.strictObject({ owner: identity, worker: identity }),
  database: configSchema.shape.database.required().partial({ verification: true })
    .and(z.record(z.string(), absolutePath)),
  githubReadbackTokenFile: absolutePath.optional(),
  custody: z.strictObject({ directory: absolutePath, witness: absolutePath, keyFile: absolutePath }),
  inventory: z.strictObject({ signature: absolutePath }),
  temporal: z.strictObject({ configFile: absolutePath, persistence: passwords, visibility: passwords }),
  dispatch: pilotDispatchSchema.safeExtend({
    repository: absolutePath, tenantRoot: absolutePath, worktreeRoot: absolutePath,
    attempt: pilotDispatchSchema.shape.attempt.unwrap().extend({
      workerProofPublicKey: absolutePath, inventoryRoot: absolutePath, ledgerPath: absolutePath,
    }),
  }),
});

const environmentId = 'g5-macmini-pilot';
const scope = {
  version: 1, kind: 'organization', organizationId: 'gogo-labs', workspaceId: 'agentic-v2', productId: 'g5-sandbox',
} as const;
type Restriction = Pick<Operation, 'channels' | 'roles' | 'resourceKinds' | 'purposes'> & Pick<Partial<Operation>, 'sharedRead'>;

function owner(resourceKinds: Restriction['resourceKinds'], purpose: string): Restriction {
  return { channels: ['cli'], roles: ['owner'], resourceKinds, purposes: [purpose] };
}

function worker(resourceKinds: Restriction['resourceKinds'], purpose: string): Restriction {
  return { channels: ['worker'], roles: ['service'], resourceKinds, purposes: [purpose] };
}

function planningEvidence(purpose: string): Restriction {
  return { channels: ['cli', 'worker'], roles: ['owner', 'service'], resourceKinds: ['brain'], purposes: [purpose], sharedRead: false };
}

const allowlist: Partial<Record<OperationId, Restriction>> = {
  'goal.create': owner(['goal'], 'planning'),
  'goal.read': owner(['goal'], 'owner-review'),
  'goal.control.owner': owner(['goal'], 'execution'),
  'plan.publish': worker(['plan'], 'planning'),
  'plan.admit': worker(['approval'], 'execution'),
  'owner_review.open': owner(['approval'], 'owner-review'),
  'owner_review.respond': owner(['approval'], 'owner-review'),
  'effect.dispatch': worker(['repository'], 'execution'),
  'effect.preplan_read': worker(['tool'], 'reason'),
  'evidence.read': planningEvidence('reason'),
  'evidence.export': planningEvidence('verify'),
  'agent.use': worker(['agent'], 'execution'),
  'usage.append': worker(['usage'], 'metering'),
  'grant.issue_root': owner(['agent', 'repository', 'task', 'usage'], 'access-control'),
  'grant.revoke': owner(['agent', 'repository'], 'access-control'),
};

const telegramGoal: Restriction = { ...owner(['goal'], 'owner-review'), channels: ['gogo_telegram'] };
const telegramV3Allowlist: typeof allowlist = {
  ...allowlist,
  'goal.read': { ...telegramGoal, channels: ['cli', 'gogo_telegram'] },
  'telegram.command.goal-status': telegramGoal,
  'telegram.command.goal-question': telegramGoal,
};

function artifacts(input: z.infer<typeof decisionsSchema>, destination: string) {
  const profile = input.policyProfile === 'telegram-v3' ? telegramV3Allowlist : allowlist;
  const rolePolicy: RolePolicy = {
    version: 1, policyId: 'g5-macmini-pilot',
    operations: OPERATION_REGISTRY.flatMap(row => {
      const restriction = profile[row.operationId];
      return restriction ? [{ ...row, ...restriction }] : [];
    }),
  };
  const policyDigest = rolePolicyDigest(rolePolicy);
  const { database, custody, dispatch } = input;
  const { app, doctor, control, recovery, provision, verification } = database;
  const inventory = { ...input.inventory, artifact: join(destination, 'inventory.bin') };

  function bind(role: 'owner' | 'worker', channel: 'cli' | 'worker') {
    const { sessionId, ...filesAndEpoch } = input.identities[role];
    const externalId = `g5-${role}`;
    const subject = { principalId: externalId, actorId: externalId };
    return {
      binding: { ...filesAndEpoch, subject, externalId },
      claims: { channel, externalId, sessionId, subject, scope, environmentId, policyDigest },
    };
  }
  const ownerIdentity = bind('owner', 'cli');
  const workerIdentity = bind('worker', 'worker');
  const common = {
    environmentId, rolePolicy, policyDigest, scope,
    identities: { owner: ownerIdentity.binding, worker: workerIdentity.binding },
    custody, inventory, dispatch,
  };

  function temporal(layout: typeof commissionTemplate.temporal | typeof doctorTemplate.temporal,
    field: 'passwordFile' | 'probePasswordFile') {
    return {
      ...layout, configFile: input.temporal.configFile,
      persistence: { version: '1.19', [field]: input.temporal.persistence[field] },
      visibility: { version: '1.14', [field]: input.temporal.visibility[field] },
    };
  }
  const commission = configSchema.parse({
    ...commissionTemplate, ...common, database, temporal: temporal(commissionTemplate.temporal, 'passwordFile'),
  });
  const diagnosis = configSchema.parse({
    ...doctorTemplate, ...common, database: { app, doctor }, temporal: temporal(doctorTemplate.temporal, 'probePasswordFile'),
  });
  const pilot = configSchema.parse({
    ...commission, database: { app, doctor, control, recovery, provision, verification }, githubReadbackTokenFile: input.githubReadbackTokenFile,
  });
  const json = (value: unknown) => JSON.stringify(value, null, 2) + '\n';
  return {
    'commission.json': json(commission), 'doctor.json': json(diagnosis), 'pilot.json': json(pilot),
    'owner-claims.json': json(ownerIdentity.claims), 'worker-claims.json': json(workerIdentity.claims),
    'inventory.bin': encodeBrainInventory(environmentId, []),
  };
}

// Node's rename can replace an empty directory. Ask the kernel to reject any existing entry.
const renameExclusive = `
import ctypes, os, sys
source, destination = map(os.fsencode, sys.argv[1:])
libc = ctypes.CDLL(None, use_errno=True)
if sys.platform == 'darwin':
    result = libc.renamex_np(source, destination, 4)  # RENAME_EXCL
elif sys.platform == 'linux':
    result = libc.renameat2(-100, source, -100, destination, 1)  # AT_FDCWD, RENAME_NOREPLACE
else:
    sys.exit('exclusive directory rename unavailable')
if result != 0:
    sys.exit(os.strerror(ctypes.get_errno()))
`;

async function main(args: string[]) {
  const [decisionsPath, outputPath] = args;
  if (args.length !== 2 || !decisionsPath || !outputPath) {
    throw new Error('usage: g5-config-gen.ts <decisions.json> <new-output-directory>');
  }
  const input = decisionsSchema.parse(JSON.parse(await readFile(decisionsPath, 'utf8')));
  const destination = resolve(outputPath);
  const files = artifacts(input, destination);

  const staging = await mkdtemp(join(dirname(destination), '.g5-config-'));
  try {
    for (const [name, contents] of Object.entries(files)) {
      const file = await open(join(staging, name), 'wx', 0o600);
      try {
        await file.chmod(0o600);
        await file.writeFile(contents);
      } finally {
        await file.close();
      }
    }
    execFileSync('python3', ['-I', '-c', renameExclusive, staging, destination], { stdio: ['ignore', 'ignore', 'pipe'] });
  } catch (error) {
    await rm(staging, { recursive: true, force: true });
    throw error;
  }
}

await main(process.argv.slice(2)).catch((error: unknown) => {
  const message = error instanceof z.ZodError
    ? error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`).join('\n')
    : error instanceof SyntaxError ? 'Invalid decisions JSON'
    : error instanceof Error ? error.message : 'Unknown error';
  console.error('G5 config generation failed. ' + message);
  process.exitCode = 1;
});
