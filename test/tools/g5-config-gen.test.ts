import { decisions, generate, generatorArgs, pilotReplanFixturePolicy } from './g5-config-fixture.ts';
import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { lstat, mkdir, mkdtemp, readFile, readdir, readlink, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { decide, OPERATION_REGISTRY, OperationSchema, rolePolicyDigest, RolePolicySchema } from '../../src/contracts/policy.ts';
import type { OperationId, PolicyAuthority, PolicyDecision, PolicyRequest } from '../../src/contracts/policy.ts';
import { decodeBrainInventory, encodeBrainInventory } from '../../src/persistence/brain-inventory-verifier.ts';
import { PolicyDenied, PolicyGate } from '../../src/persistence/policy.ts';
import { ConnectionBroker, scopeKey, transaction } from '../../src/persistence/postgres.ts';
import type { Connection } from '../../src/persistence/postgres.ts';
import { configSchema } from '../../tools/g5-pilot.ts';
import { checkStaticConfigPair } from '../../tools/g5-preflight.ts';
import commissionTemplate from '../../deploy/g5/templates/commission.json' with { type: 'json' };
import { grant, grantRef, hash, session } from '../contracts/fixtures.ts';

const repo = fileURLToPath(new URL('../..', import.meta.url));
const environmentId = 'g5-macmini-pilot';
const scope = { version: 1, kind: 'organization', organizationId: 'gogo-labs', workspaceId: 'agentic-v2', productId: 'g5-sandbox' };
const operations = [
  ['goal.create', ['cli'], ['owner'], 'planning', ['goal']],
  ['goal.read', ['cli'], ['owner'], 'owner-review', ['goal']],
  ['goal.control.owner', ['cli'], ['owner'], 'execution', ['goal']],
  ['plan.publish', ['worker'], ['service'], 'planning', ['plan']],
  ['plan.admit', ['worker'], ['service'], 'execution', ['approval']],
  ['owner_review.open', ['cli'], ['owner'], 'owner-review', ['approval']],
  ['owner_review.respond', ['cli'], ['owner'], 'owner-review', ['approval']],
  ['usage.append', ['worker'], ['service'], 'metering', ['usage']],
  ['effect.dispatch', ['worker'], ['service'], 'execution', ['repository']],
  ['effect.preplan_read', ['worker'], ['service'], 'reason', ['tool']],
  ['evidence.read', ['cli', 'worker'], ['owner', 'service'], 'reason', ['brain']],
  ['evidence.export', ['cli', 'worker'], ['owner', 'service'], 'verify', ['brain']],
  ['agent.use', ['worker'], ['service'], 'execution', ['agent']],
  ['grant.revoke', ['cli'], ['owner'], 'access-control', ['agent', 'repository']],
  ['grant.issue_root', ['cli'], ['owner'], 'access-control', ['agent', 'repository', 'task', 'usage']],
] as const;

void test('#246 F-11 the opt-in delegation issuer DSN reaches commission.json and never pilot.json', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  const chosen = decisions(root);
  const issuer = join(root, 'custody', 'delegation-issuer.dsn');
  await writeFile(input, JSON.stringify({ ...chosen, database: { ...chosen.database, delegationIssuer: issuer, delegationAttestor: issuer + '.attestor' } }));
  const result = generate(input, destination);
  assert.equal(result.status, 0, `exit=${result.status}\n${result.stderr}`);
  const read = async (name: string) => configSchema.parse(JSON.parse(await readFile(join(destination, name), 'utf8')));
  assert.equal((await read('commission.json')).database.delegationIssuer, issuer);
  assert.equal((await read('commission.json')).database.delegationAttestor, issuer + '.attestor');
  assert.equal((await read('doctor.json')).database.delegationAttestor, undefined);
  assert.equal((await read('pilot.json')).database.delegationAttestor, undefined);
  assert.equal((await read('pilot.json')).database.delegationIssuer, undefined);
  assert.equal((await read('doctor.json')).database.delegationIssuer, undefined);
});

void test('generator writes the pilot allowlist and scope through its CLI', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  const chosen = decisions(root);
  await writeFile(input, JSON.stringify(chosen));
  const result = generate(input, destination);
  assert.equal(result.status, 0, `exit=${result.status}\n${result.stderr}`);
  const names = ['commission.json', 'doctor.json', 'inventory.bin', 'owner-claims.json', 'pilot.json', 'worker-claims.json'];
  assert.deepEqual((await readdir(destination)).sort(), names);
  const directory = await lstat(destination);
  assert.ok(directory.isDirectory());
  assert.equal(directory.mode & 0o7777, 0o700);
  const path = (name: string) => join(destination, name);
  for (const name of names) {
    const info = await lstat(path(name));
    assert.ok(info.isFile());
    assert.equal(info.mode & 0o7777, 0o600, name);
  }

  const readJson = async (name: string): Promise<unknown> => JSON.parse(await readFile(path(name), 'utf8'));
  const [commission, doctor, pilot] = await Promise.all(['commission.json', 'doctor.json', 'pilot.json']
    .map(async name => configSchema.parse(await readJson(name))));
  assert.ok(commission && doctor && pilot);
  assert.equal(pilot.githubReadbackTokenFile, chosen.githubReadbackTokenFile);
  assert.equal(commission.githubReadbackTokenFile, undefined);
  assert.equal(doctor.githubReadbackTokenFile, undefined);
  const expectedPolicy = operations.map(([operationId, channels, roles, purpose, resourceKinds]) => ({
    ...OPERATION_REGISTRY.find(row => row.operationId === operationId)!, channels, roles,
    purposes: [purpose], resourceKinds, sharedRead: false,
  }));
  const policyDigest = rolePolicyDigest(commission.rolePolicy);
  assert.equal(policyDigest, '6ec0090ac661eb837389c0a51e35af9d2fc436019ce4e7f81f00d760ab91dac8');
  for (const config of [commission, doctor, pilot]) {
    assert.deepEqual(config.scope, scope);
    assert.equal(config.environmentId, environmentId);
    assert.deepEqual(config.rolePolicy.operations, expectedPolicy);
    assert.equal(rolePolicyDigest(config.rolePolicy), policyDigest);
    assert.equal(config.policyDigest, policyDigest);
    assert.deepEqual(config.dispatch, chosen.dispatch);
    assert.deepEqual(config.custody, chosen.custody);
    assert.deepEqual(config.inventory, { artifact: path('inventory.bin'), signature: chosen.inventory.signature });
    assert.partialDeepStrictEqual(config.temporal, {
      serverDbHost: 'pg', serverDbPort: 5432, probeDbHost: '127.0.0.1', probeDbPort: 55432,
      frontendAddress: '127.0.0.1:7233', configFile: chosen.temporal.configFile,
    });
    for (const [role, channel] of [['owner', 'cli'], ['worker', 'worker']] as const) {
      const externalId = `g5-${role}`;
      const { sessionId, ...filesAndEpoch } = chosen.identities[role];
      const subject = { principalId: externalId, actorId: externalId };
      assert.deepEqual(config.identities[role], { subject, externalId, ...filesAndEpoch });
      assert.deepEqual(await readJson(role + '-claims.json'), {
        channel, externalId, subject, sessionId, scope, environmentId, policyDigest,
      });
    }
  }
  t.diagnostic(`commission.json, doctor.json, pilot.json, owner-claims.json, worker-claims.json policyDigest=${policyDigest}`);
  const { app, doctor: doctorDsn, control, recovery, provision, verification } = chosen.database;
  assert.deepEqual(commission.database, chosen.database);
  assert.deepEqual(doctor.database, { app, doctor: doctorDsn });
  assert.deepEqual(pilot.database, { app, doctor: doctorDsn, control, recovery, provision, verification });
  for (const [store, version] of [['persistence', '1.19'], ['visibility', '1.14']] as const) {
    assert.deepEqual(commission.temporal[store], { version, passwordFile: chosen.temporal[store].passwordFile });
    assert.deepEqual(doctor.temporal[store], { version, probePasswordFile: chosen.temporal[store].probePasswordFile });
    assert.deepEqual(pilot.temporal[store], commission.temporal[store]);
  }
  const inventory = await readFile(path('inventory.bin'));
  assert.deepEqual(inventory, encodeBrainInventory(environmentId, []));
  assert.deepEqual(decodeBrainInventory(inventory), { environmentId, rows: [] });

  const checkPair = async () => (await checkStaticConfigPair(path('commission.json'), path('doctor.json'), userInfo().uid)).results;
  const pass = ['config', 'temporal', 'deployment'].map(name => ({ name, status: 'PASS', reason: 'valid' }));
  assert.deepEqual(await checkPair(), pass);
  for (const [label, tampered, expected] of [
    ['digest', { ...doctor, policyDigest: '0'.repeat(64) }, [...pass.slice(0, 2),
      { name: 'deployment', status: 'FAIL', reason: 'deployment_mismatch' }]],
    ['subject', { ...doctor, identities: { ...doctor.identities,
      worker: { ...doctor.identities.worker, subject: { ...doctor.identities.worker.subject, actorId: 'another-worker' } } } },
    [...pass.slice(0, 2), { name: 'deployment', status: 'FAIL', reason: 'deployment_mismatch' }]],
    ['Temporal version', { ...doctor, temporal: { ...doctor.temporal, persistence: { ...doctor.temporal.persistence, version: '1.18' } } },
    [...pass.slice(0, 2), { name: 'deployment', status: 'FAIL', reason: 'deployment_mismatch' }]],
    ['malformed Temporal version', { ...doctor, temporal: { ...doctor.temporal,
      persistence: { ...doctor.temporal.persistence, version: 'invalid' } } },
    [pass[0], { name: 'temporal', status: 'FAIL', reason: 'invalid_temporal_settings' }]],
  ] as const) {
    await writeFile(path('doctor.json'), JSON.stringify(tampered));
    assert.deepEqual(await checkPair(), expected, label);
  }
});

void test('the explicit Telegram policy profile changes only Goal status and question authorization', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-telegram-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const chosen = decisions(root);
  const input = join(root, 'decisions.json');
  const readArtifact = async (directory: string, name: string): Promise<unknown> =>
    JSON.parse(await readFile(join(directory, name), 'utf8'));
  async function generateProfile(name: string, profile?: string) {
    await writeFile(input, JSON.stringify(profile === undefined ? chosen : { ...chosen, policyProfile: profile }));
    const destination = join(root, name);
    const result = generate(input, destination);
    t.diagnostic(`node ${generatorArgs(input, destination).join(' ')} => exit=${result.status}${result.stderr ? ` ${result.stderr.trim()}` : ''}`);
    return { destination, result };
  }

  const reviewPurpose = 'owner-review';
  const goalId = 'g5-pilot-goal';
  const status = 'telegram.command.goal-status';
  const question = 'telegram.command.goal-question';
  async function authorize(pilot: ReturnType<typeof configSchema.parse>, operation: OperationId, expected: string,
    { channel = 'gogo_telegram', role = 'owner', hasGrant = true, purpose = reviewPurpose }: {
      channel?: 'gogo_telegram' | 'cli'; role?: 'owner' | 'employee'; hasGrant?: boolean; purpose?: string;
    } = {}) {
    const { environmentId, policyDigest, rolePolicy, scope } = pilot;
    const { subject: goalOwner, epoch: scopeEpoch } = pilot.identities.owner;
    const subject = role === 'owner' ? goalOwner : { principalId: 'g5-employee', actorId: 'g5-employee' };
    const context = createTrustedAdapter(() => ({
      ...session(subject, scope, role), channel, scopeEpoch,
      ...(channel === 'gogo_telegram' && { telegram: { botId: '100', chatId: '-200', topicId: '300', userId: '400' } }),
    }), scope)(null);
    const row = OperationSchema.parse(OPERATION_REGISTRY.find(row => row.operationId === operation));
    const resource = { kind: 'goal', scope, resourceId: goalId } as const;
    const now = chosen.dispatch.createdAt;
    const permission = {
      ...grant(subject, { version: 1, capabilityId: operation, resource, action: row.action, purpose, exportAllowed: false },
        'goal-caller-grant', scope),
      grantor: goalOwner, issuedAt: now, expiresAt: chosen.dispatch.grantExpiresAt, policyVersion: rolePolicy.policyId,
    };
    const request: PolicyRequest = {
      version: 1, operation, resource, purpose, grant: grantRef(permission.grantId), correlationId: operation,
    };
    const head = { sequence: 0, hash };
    const authority: PolicyAuthority = {
      version: 1, now, channel, environmentId, rolePolicy, registryRow: row, goalOwner,
      epoch: { version: 1, scopeEpoch, denyWatermark: head.sequence, denyHead: head.hash, environmentId, rolePolicyDigest: policyDigest },
      membership: { principal: context.principal, active: true, scopeEpoch, purposes: [purpose], privileges: [row.privilege] },
      grants: { version: 1, now, policyVersion: rolePolicy.policyId, denyWatermark: head.sequence,
        replayedDenyWatermark: head.sequence, grants: [], revokedGrantIds: [] },
    };
    const unused = () => assert.fail('unexpected checkout');
    let denial: PolicyDecision | undefined;
    const gate = new PolicyGate({
      environmentId, policyDigest, join: () => Promise.resolve(head), head: () => Promise.resolve(head),
      bind: () => Promise.resolve(), authority: () => Promise.resolve(authority),
      recordDenial: (_context, _head, decision) => { denial = decision; return Promise.resolve(); },
      transactions: new ConnectionBroker({ connect: unused, end: unused }, { head: () => Promise.resolve(head) }),
    });
    const client: Connection = {
      query: (statement, parameters) => {
        if (statement.startsWith('SELECT body FROM v2.policy_caller_grants')) {
          assert.deepEqual(parameters, [scopeKey(scope), permission.grantId, permission.revision, permission.revokeEpoch,
            'goal', goalId, operation]);
          return Promise.resolve({ rows: hasGrant ? [{ body: permission }] : [], rowCount: hasGrant ? 1 : 0 });
        }
        assert.ok(['BEGIN', 'COMMIT', 'ROLLBACK'].includes(statement) || statement.startsWith('SELECT v2.record_policy_allow'));
        return Promise.resolve({ rows: [], rowCount: 1 });
      },
      release() {},
    };

    let worked = false;
    const run = transaction(client, async sql => {
      const decision = await gate.authorizeIn(sql, context, request, { kind: 'read' });
      await gate.withAuthorizedIn(sql, operation, decision, () => { worked = true; return Promise.resolve(); });
      return decision;
    });
    let result: Readonly<PolicyDecision>;
    if (expected === 'allow') {
      result = await run;
    } else {
      await assert.rejects(run, (error: unknown) => error instanceof PolicyDenied && error.code === expected);
      assert.ok(denial);
      result = denial;
    }
    t.diagnostic(`PolicyGate.authorizeIn ${policyDigest} ${channel}/${role} ${operation} grant=${hasGrant}` +
      ` => ${result.outcome}/${result.code}, work=${worked}`);
    const allowed = expected === 'allow';
    assert.deepEqual([result.outcome, result.code, worked], [allowed ? 'allow' : 'deny', expected, allowed]);
  }

  const defaultProfile = await generateProfile('v2');
  assert.equal(defaultProfile.result.status, 0, defaultProfile.result.stderr);
  const v2 = configSchema.parse(await readArtifact(defaultProfile.destination, 'pilot.json'));
  for (const operation of [status, 'goal.read', question] as const) await authorize(v2, operation, 'role_not_allowed');
  await authorize(v2, 'goal.read', 'allow', { channel: 'cli' });

  const unknown = await generateProfile('unknown', 'telegram-v9');
  assert.equal(unknown.result.status, 1);
  assert.match(unknown.result.stderr, /policyProfile/);
  await assert.rejects(lstat(unknown.destination), { code: 'ENOENT' });

  const telegramProfile = await generateProfile('v3', 'telegram-v3');
  assert.equal(telegramProfile.result.status, 0, telegramProfile.result.stderr);
  const v3 = configSchema.parse(await readArtifact(telegramProfile.destination, 'pilot.json'));
  const telegramRows = new Map(v3.rolePolicy.operations.map(row => [row.operationId, row]));
  const common = { version: 1, roles: ['owner'], resourceKinds: ['goal'], purposes: [reviewPurpose],
    grantSubject: 'caller', order: 'none', sharedRead: false };
  for (const [operationId, channels, action, privilege, approvalClass] of [
    ['goal.read', ['cli', 'gogo_telegram'], 'read', 'goal_read', 'read_only'],
    [status, ['gogo_telegram'], 'read', 'goal_read', 'read_only'],
    [question, ['gogo_telegram'], 'question', 'command', 'none'],
  ] as const) {
    assert.deepEqual(telegramRows.get(operationId), { ...common, operationId, channels, action, privilege, approvalClass });
  }
  assert.equal(v3.rolePolicy.operations.length, v2.rolePolicy.operations.length + 2);
  assert.deepEqual(v3.rolePolicy.operations.map(row => row.operationId),
    OPERATION_REGISTRY.map(row => row.operationId).filter(operation => telegramRows.has(operation)));
  assert.deepEqual(v3.rolePolicy.operations.filter(row => !['goal.read', status, question].includes(row.operationId)),
    v2.rolePolicy.operations.filter(row => row.operationId !== 'goal.read'));
  const policyDigest = rolePolicyDigest(v3.rolePolicy);
  assert.equal(v3.rolePolicy.version, v2.rolePolicy.version);
  assert.equal(v3.rolePolicy.policyId, v2.rolePolicy.policyId);
  assert.notEqual(policyDigest, v2.policyDigest);
  for (const name of ['commission.json', 'doctor.json', 'pilot.json']) {
    const config = configSchema.parse(await readArtifact(telegramProfile.destination, name));
    assert.deepEqual(config.rolePolicy, v3.rolePolicy, name);
    assert.equal(config.policyDigest, policyDigest, name);
  }
  for (const name of ['owner-claims.json', 'worker-claims.json']) {
    assert.partialDeepStrictEqual(await readArtifact(telegramProfile.destination, name), { policyDigest });
  }
  t.diagnostic(`commission.json, doctor.json, pilot.json, owner-claims.json, worker-claims.json policyDigest=${policyDigest}`);
  for (const operation of [status, 'goal.read', question] as const) await authorize(v3, operation, 'allow');
  await authorize(v3, 'goal.read', 'allow', { channel: 'cli' });
  for (const operation of ['telegram.command.goal-approve', 'telegram.command.goal-run',
    'telegram.command.goal-request-changes'] as const) await authorize(v3, operation, 'role_not_allowed');
  await authorize(v3, status, 'role_not_allowed', { role: 'employee' });
  await authorize(v3, status, 'grant_invalid_or_expired', { hasGrant: false });

  // #269: v4 adds only Telegram Goal creation to v3; v3 keeps its digest and still refuses it.
  const intakeProfile = await generateProfile('v4', 'telegram-v4');
  assert.equal(intakeProfile.result.status, 0, intakeProfile.result.stderr);
  const v4 = configSchema.parse(await readArtifact(intakeProfile.destination, 'pilot.json'));
  const create = (pilot: typeof v4) => pilot.rolePolicy.operations.find(row => row.operationId === 'goal.create');
  assert.deepEqual(create(v4), { ...create(v3), channels: ['cli', 'gogo_telegram'] });
  assert.deepEqual(v4.rolePolicy.operations.filter(row => row.operationId !== 'goal.create'),
    v3.rolePolicy.operations.filter(row => row.operationId !== 'goal.create'));
  assert.notEqual(rolePolicyDigest(v4.rolePolicy), policyDigest);
  assert.equal(rolePolicyDigest(v3.rolePolicy), policyDigest);
  await authorize(v4, 'goal.create', 'allow', { purpose: 'planning' });
  await authorize(v4, 'goal.create', 'allow', { purpose: 'planning', channel: 'cli' });
  await authorize(v3, 'goal.create', 'role_not_allowed', { purpose: 'planning' });
  await authorize(v4, 'goal.create', 'role_not_allowed', { purpose: 'planning', role: 'employee' });
  await authorize(v4, 'goal.create', 'grant_invalid_or_expired', { purpose: 'planning', hasGrant: false });
});

void test('Owner can revoke builder grants and the verifier grant in the revoke fixture', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-revoke-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  const chosen = decisions(root);
  await writeFile(input, JSON.stringify(chosen));
  const result = generate(input, destination);
  assert.equal(result.status, 0, result.stderr);
  const pilot = configSchema.parse(JSON.parse(await readFile(join(destination, 'pilot.json'), 'utf8')));
  const { subject, epoch: scopeEpoch } = pilot.identities.owner;
  const context = createTrustedAdapter(() => ({
    ...session(subject, pilot.scope, 'owner'), scopeEpoch, sessionId: chosen.identities.owner.sessionId,
  }))(null);
  const now = chosen.dispatch.createdAt;
  const authority: PolicyAuthority = {
    version: 1, now, channel: 'cli', environmentId: pilot.environmentId, rolePolicy: pilot.rolePolicy,
    registryRow: OperationSchema.parse(OPERATION_REGISTRY.find(row => row.operationId === 'grant.revoke')),
    epoch: { version: 1, scopeEpoch, denyWatermark: 0, denyHead: hash,
      environmentId: pilot.environmentId, rolePolicyDigest: pilot.policyDigest },
    membership: { principal: context.principal, active: true, scopeEpoch, purposes: ['access-control'], privileges: ['command'] },
    grants: { version: 1, now, policyVersion: pilot.rolePolicy.policyId, denyWatermark: 0,
      replayedDenyWatermark: 0, grants: [], revokedGrantIds: [] },
    revocation: { grantor: subject, grantorActive: true },
  };

  for (const [kind, resourceId] of [['agent', chosen.dispatch.agentId], ['repository', hash], ['task', 'g5-proof']] as const) {
    await t.test(kind, () => {
      const rolePolicy = kind === 'task' ? pilotReplanFixturePolicy(pilot.rolePolicy, true) : pilot.rolePolicy;
      const commandId = `revoke-${kind}`;
      const decision = decide(context, {
        version: 1, operation: 'grant.revoke', resource: { kind, scope: pilot.scope, resourceId },
        purpose: 'access-control', correlationId: commandId,
      }, { ...authority, rolePolicy, epoch: { ...authority.epoch, rolePolicyDigest: rolePolicyDigest(rolePolicy) } },
      { kind: 'policy_mutation', commandId });
      assert.equal(decision.outcome, 'allow', decision.code);
    });
  }
});

async function pilotPlanningScenarios(t: TestContext) {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-planning-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  await writeFile(input, JSON.stringify(decisions(root)));
  const result = generate(input, destination);
  assert.equal(result.status, 0, result.stderr);
  const readJson = async (name: string): Promise<unknown> => JSON.parse(await readFile(join(destination, name), 'utf8'));
  const pilot = configSchema.parse(await readJson('pilot.json'));
  const accounts = {
    owner: { role: 'owner', channel: 'cli', claims: await readJson('owner-claims.json') },
    worker: { role: 'service', channel: 'worker', claims: await readJson('worker-claims.json') },
  } as const;
  const { environmentId, policyDigest, rolePolicy, scope } = pilot;
  assert.ok(pilot.dispatch);
  const { createdAt, grantExpiresAt } = pilot.dispatch;
  const path = { scope, goalId: 'g5-pilot-goal', planId: 'g5-pilot-plan' };
  const taskId = 'g5-pilot-task';

  function scenario(grantName: string, caller: keyof typeof accounts,
    operation: 'effect.preplan_read' | 'evidence.read' | 'evidence.export',
    resource: PolicyRequest['resource'], purpose: 'reason' | 'verify',
    phase?: { phase: 'plan'; role: 'synthesis' } | { phase: 'critique'; role: 'challenger' },
    channel = accounts[caller].channel) {
    const { role, claims } = accounts[caller];
    assert.ok(claims && typeof claims === 'object' && 'sessionId' in claims && typeof claims.sessionId === 'string');
    const { sessionId } = claims;
    const { subject, epoch: scopeEpoch } = pilot.identities[caller];
    const context = createTrustedAdapter(() => ({
      ...session(subject, scope, role), channel, scopeEpoch, sessionId,
    }), scope)(null);
    const registryRow = OperationSchema.parse(OPERATION_REGISTRY.find(row => row.operationId === operation));
    const permission = {
      ...grant(subject, {
        version: 1, capabilityId: phase ? resource.resourceId : grantName,
        resource, action: registryRow.action, purpose, exportAllowed: Boolean(phase) || operation === 'evidence.export',
      }, grantName, scope),
      grantor: pilot.identities.owner.subject, issuedAt: createdAt, expiresAt: grantExpiresAt, policyVersion: rolePolicy.policyId,
    };
    const authority: PolicyAuthority = {
      version: 1, now: createdAt, channel, environmentId, rolePolicy, registryRow,
      epoch: { version: 1, scopeEpoch, denyWatermark: 0, denyHead: hash, environmentId, rolePolicyDigest: policyDigest },
      membership: { principal: context.principal, active: true, scopeEpoch, purposes: ['reason', 'verify'],
        privileges: channel === 'worker' ? ['dispatch', 'read', 'export'] : ['read', 'export'] },
      grants: { version: 1, now: createdAt, policyVersion: rolePolicy.policyId, denyWatermark: 0,
        replayedDenyWatermark: 0, grants: [permission], revokedGrantIds: [] },
      ...(phase && { approval: { kind: 'pilot_preplan', path, taskId, scopeEpoch, revision: 1, envelopeDigest: hash, ...phase } }),
    };
    const request: PolicyRequest = {
      version: 1, operation, resource, purpose, grant: grantRef(permission.grantId), correlationId: grantName,
      ...(phase && { approval: { path, taskId, planDigest: hash }, expectedRevision: 1 }),
    };
    const binding = phase ? { kind: 'attempt', attemptId: grantName, leaseId: 'pilot-lease', leaseEpoch: 1 } : { kind: 'read' };
    return { request, authority, permission, evaluate: (input = request, facts = authority) => decide(context, input, facts, binding) };
  }

  const plannerTool = { scope, kind: 'tool', resourceId: 'reasoning-launcher-openrouter' } as const;
  const criticTool = { ...plannerTool, resourceId: 'reasoning-launcher-claude' };
  const brain = { scope, kind: 'brain', resourceId: 'g5-pilot-planning' } as const;
  const plan = { phase: 'plan', role: 'synthesis' } as const;
  const critique = { phase: 'critique', role: 'challenger' } as const;
  return {
    policyDigest, scope,
    planner: scenario('effect.preplan_read', 'worker', 'effect.preplan_read', plannerTool, 'reason', plan),
    critic: scenario('criticPreplanRead', 'worker', 'effect.preplan_read', criticTool, 'reason', critique),
    workerRead: scenario('evidence.read', 'worker', 'evidence.read', brain, 'reason'),
    ownerRead: scenario('ownerEvidenceRead', 'owner', 'evidence.read', brain, 'reason'),
    workerExport: scenario('evidence.export', 'worker', 'evidence.export', brain, 'verify'),
    ownerExport: scenario('ownerEvidenceExport', 'owner', 'evidence.export', brain, 'verify'),
    ownerLauncher: (channel: 'cli' | 'worker') =>
      scenario('effect.preplan_read', 'owner', 'effect.preplan_read', plannerTool, 'reason', plan, channel),
  };
}

void test('the generated pilot policy allows the six planning grants', async t => {
  const { policyDigest, planner, critic, workerRead, ownerRead, workerExport, ownerExport } = await pilotPlanningScenarios(t);
  t.diagnostic(`pilot.json policyDigest=${policyDigest}`);
  for (const caller of [planner, critic, workerRead, ownerRead, workerExport, ownerExport]) {
    await t.test(caller.permission.grantId, subtest => {
      const { outcome, code } = caller.evaluate();
      subtest.diagnostic(`decide() => ${outcome} / ${code}`);
      assert.deepEqual({ outcome, code }, { outcome: 'allow', code: 'allow' });
    });
  }
});

void test('the generated pilot policy denies planning requests outside their grants', async t => {
  const { scope, planner, critic, workerRead, ownerRead, workerExport, ownerLauncher } = await pilotPlanningScenarios(t);
  const preplanRead = planner.request;
  const preplanRegistryRow = planner.authority.registryRow;
  assert.ok(preplanRegistryRow);
  const read = workerRead.request;
  const exportRequest = workerExport.request;
  const exported = workerExport.permission;
  for (const [label, code, evaluate] of [
    ['Owner calls launcher on CLI', 'channel_not_allowed', () => ownerLauncher('cli').evaluate()],
    ['pilot preplan read excludes Owner on the registry-allowed worker channel', 'role_not_allowed', () => {
      assert.ok(preplanRegistryRow.roles.includes('owner'));
      assert.ok(preplanRegistryRow.channels.includes('worker'));
      return ownerLauncher('worker').evaluate();
    }],
    ['pilot preplan read excludes repository resources', 'cross_scope_resource', () => {
      assert.ok(preplanRegistryRow.resourceKinds.includes('repository'));
      return planner.evaluate({
        ...preplanRead, resource: { ...preplanRead.resource, kind: 'repository', resourceId: hash },
      });
    }],
    ['pilot preplan read excludes the verify purpose', 'role_not_allowed', () => {
      assert.ok(preplanRegistryRow.purposes.includes('verify'));
      return planner.evaluate({ ...preplanRead, purpose: 'verify' });
    }],
    ['wrong read purpose', 'role_not_allowed', () => workerRead.evaluate({ ...read, purpose: 'verify' })],
    ['wrong resource kind', 'cross_scope_resource',
      () => workerRead.evaluate({ ...read, resource: { ...read.resource, kind: 'source' } })],
    ['wrong resource ID', 'grant_subject_action_resource_mismatch',
      () => workerRead.evaluate({ ...read, resource: { ...read.resource, resourceId: 'another-brain' } })],
    ['another Product scope', 'cross_scope_resource', () => workerRead.evaluate({
      ...read, resource: { ...read.resource, scope: { ...scope, productId: 'another-product' } },
    })],
    ['pilot evidence export excludes another Product scope', 'cross_scope_resource', () => {
      assert.equal(workerExport.authority.registryRow?.sharedRead, true);
      return workerExport.evaluate({
        ...exportRequest, resource: { ...exportRequest.resource, scope: { ...scope, productId: 'another-product' } },
      });
    }],
    ['Owner presents worker grant', 'grant_subject_action_resource_mismatch', () => ownerRead.evaluate(
      { ...ownerRead.request, grant: read.grant },
      { ...ownerRead.authority, grants: { ...ownerRead.authority.grants, grants: [workerRead.permission] } })],
    ['worker presents Owner grant', 'grant_subject_action_resource_mismatch', () => workerRead.evaluate(
      { ...read, grant: ownerRead.request.grant },
      { ...workerRead.authority, grants: { ...workerRead.authority.grants, grants: [ownerRead.permission] } })],
    ['export lacks exportAllowed', 'grant_subject_action_resource_mismatch', () => workerExport.evaluate(workerExport.request, {
      ...workerExport.authority, grants: { ...workerExport.authority.grants,
        grants: [{ ...exported, capability: { ...exported.capability, exportAllowed: false } }] },
    })],
    ['launcher lacks approval', 'current_owner_approval_required',
      () => planner.evaluate(planner.request, { ...planner.authority, approval: undefined })],
    ['launcher presents approval for the other phase', 'current_owner_approval_required',
      () => planner.evaluate(planner.request, { ...planner.authority, approval: critic.authority.approval })],
  ] as const) {
    await t.test(label, subtest => {
      const { outcome, code: actualCode } = evaluate();
      subtest.diagnostic(`decide() => ${outcome} / ${actualCode}`);
      assert.deepEqual({ outcome, code: actualCode }, { outcome: 'deny', code });
    });
  }
});

void test('the shipped template lacks the pilot allowlist and scope', () => {
  const template = RolePolicySchema.parse(commissionTemplate.rolePolicy);
  assert.notDeepEqual(template.operations.map(row => row.operationId), operations.map(([operation]) => operation));
  assert.notDeepEqual(commissionTemplate.scope, scope);
});

void test('invalid operator decisions fail before creating the output directory', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-invalid-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  const chosen = decisions(root);
  for (const [overrides, field] of [
    [{ dispatch: { ...chosen.dispatch, baseSha: undefined } }, 'dispatch.baseSha'],
    [{ dispatch: { ...chosen.dispatch, grantExpiresAt: chosen.dispatch.createdAt } }, 'dispatch.grantExpiresAt'],
    [{ dispatch: { ...chosen.dispatch, grantExpiresAt: '2026-12-05T00:00:01Z' } }, 'dispatch.grantExpiresAt'],
    [{ database: { ...chosen.database, verification: undefined } }, 'database.verification'],
  ] as const) {
    await writeFile(input, JSON.stringify({ ...chosen, ...overrides }));
    const result = generate(input, destination);
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes(field), result.stderr);
    await assert.rejects(lstat(destination), { code: 'ENOENT' });
  }
});

void test('concurrent generation and retries preserve an existing output or symlink', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-exclusive-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  await writeFile(input, JSON.stringify(decisions(root)));
  const run = () => promisify(execFile)(process.execPath, generatorArgs(input, destination), { cwd: repo });
  const results = await Promise.allSettled([run(), run()]);
  assert.deepEqual(results.map(result => result.status).sort(), ['fulfilled', 'rejected']);
  assert.equal((await readdir(destination)).length, 6);
  const original = await readFile(join(destination, 'pilot.json'));
  assert.equal(generate(input, destination).status, 1);
  assert.deepEqual(await readFile(join(destination, 'pilot.json')), original);

  const existing = join(root, 'existing');
  const link = join(root, 'linked');
  const sentinel = join(existing, 'pilot.json');
  await mkdir(existing);
  await writeFile(sentinel, 'custodian config');
  await symlink(existing, link);
  for (const output of [existing, link]) {
    assert.equal(generate(input, output).status, 1);
    assert.deepEqual(await readdir(existing), ['pilot.json']);
    assert.equal(await readFile(sentinel, 'utf8'), 'custodian config');
  }
  assert.equal(await readlink(link), existing);
});

void test('publish failure leaves the destination absent and the same CLI invocation can retry', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-publish-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  await writeFile(input, JSON.stringify(decisions(root)));
  const preload = join(root, 'fail-publish.mjs');
  await writeFile(preload, `
    import fs from 'node:fs/promises';
    import { syncBuiltinESMExports } from 'node:module';
    import { basename, dirname } from 'node:path';
    const open = fs.open;
    fs.open = async (path, ...args) => {
      const file = await open(path, ...args);
      if (basename(path) === 'inventory.bin') {
        const close = file.close.bind(file);
        file.close = async () => {
          await close();
          // Invalidate the publish source after the final staged file has closed.
          await fs.rm(dirname(path), { recursive: true });
        };
      }
      return file;
    };
    syncBuiltinESMExports();
  `);
  const failed = spawnSync(process.execPath, ['--import', preload, ...generatorArgs(input, destination)], {
    cwd: repo, encoding: 'utf8',
  });
  assert.ifError(failed.error);
  assert.equal(failed.status, 1);
  assert.match(failed.stderr, /No such file or directory/i);
  await assert.rejects(lstat(destination), { code: 'ENOENT' });
  const retry = generate(input, destination);
  assert.equal(retry.status, 0, retry.stderr);
  assert.deepEqual((await readdir(destination)).sort(),
    ['commission.json', 'doctor.json', 'inventory.bin', 'owner-claims.json', 'pilot.json', 'worker-claims.json']);
});

void test('publish refuses to replace even an empty destination directory', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-empty-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  await writeFile(input, JSON.stringify(decisions(root)));
  await mkdir(destination);
  const original = await lstat(destination);
  assert.equal(generate(input, destination).status, 1);
  assert.equal((await lstat(destination)).ino, original.ino);
  assert.deepEqual(await readdir(destination), []);
});

void test('a later write failure preserves a replacement at an earlier output path', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-rollback-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  const preload = join(root, 'fail-write.mjs');
  await writeFile(input, JSON.stringify(decisions(root)));
  await writeFile(preload, `
    import fs from 'node:fs/promises';
    import { syncBuiltinESMExports } from 'node:module';
    import { basename, dirname, join } from 'node:path';
    const destination = process.argv[3];
    const open = fs.open;
    fs.open = async (path, ...args) => {
      const file = await open(path, ...args);
      if (basename(path) === 'doctor.json') {
        file.writeFile = async () => {
          await fs.readFile(join(dirname(path), 'commission.json'));
          await fs.mkdir(destination, { recursive: true });
          const replacement = join(destination, 'replacement');
          await fs.writeFile(replacement, 'custodian config');
          await fs.rename(replacement, join(destination, 'commission.json'));
          throw new Error('injected doctor write failure');
        };
      }
      return file;
    };
    syncBuiltinESMExports();
  `);
  const result = spawnSync(process.execPath, ['--import', preload, ...generatorArgs(input, destination)], {
    cwd: repo, encoding: 'utf8',
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /injected doctor write failure/);
  assert.equal(await readFile(join(destination, 'commission.json'), 'utf8'), 'custodian config');
  assert.deepEqual(await readdir(destination), ['commission.json']);
  assert.deepEqual((await readdir(root)).sort(), ['decisions.json', 'fail-write.mjs', 'generated']);
});

void test('the checklist assigns owner-proof signing to the Owner on their own machine', async () => {
  const checklist = await readFile(join(repo, 'docs/g5-mac-mini-checklist.md'), 'utf8');
  const signing = checklist.split('### Ký và bàn giao artifact\n')[1]?.split('\n## 2.')[0];
  assert.ok(signing);
  const owner = signing.split('**Owner trên máy riêng.**')[1]?.split('**Custodian trên máy ký.**')[0];
  assert.ok(owner);
  const custodian = signing.split('**Custodian trên máy ký.**')[1];
  assert.ok(custodian);
  const ownerProof = /^node --import tsx tools\/g5-owner-sign\.ts proof "\$OWNER_KEY_FILE" owner\.pub "\$G5_CONFIG_DIR\/owner-claims\.json" owner-proof\.json$/m;
  assert.match(owner, ownerProof);
  assert.doesNotMatch(custodian, /\$\{?OWNER_KEY_FILE|^.*\bproof\b .* owner-proof\.json$/m);
  assert.match(custodian, /^node --import tsx tools\/g5-owner-sign\.ts proof "\$WORKER_KEY_FILE" worker\.pub "\$G5_CONFIG_DIR\/worker-claims\.json" worker-proof\.json$/m);
  assert.match(custodian, /^node --import tsx tools\/g5-owner-sign\.ts inventory "\$INVENTORY_KEY_FILE" inventory-pin\.json "\$G5_CONFIG_DIR\/inventory\.bin" inventory\.sig$/m);
});

void test('the checklist retires the bootstrap DSN and preserves the generated pilot', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-config-gen-checklist-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  const chosen = decisions(root);
  await writeFile(input, JSON.stringify(chosen));
  const generated = generate(input, destination);
  assert.equal(generated.status, 0, generated.stderr);
  await writeFile(chosen.database.bootstrap, 'bootstrap DSN fixture', { mode: 0o600 });
  const pilot = join(destination, 'pilot.json');
  const before = await readFile(pilot);
  const checklist = await readFile(join(repo, 'docs/g5-mac-mini-checklist.md'), 'utf8');
  const block = checklist.split('```').find(section => section.startsWith('sh\n') && section.includes('test -f "$G5_PILOT_CONFIG"'));
  assert.ok(block);
  const result = spawnSync('sh', ['-ec', block.slice(3)], {
    encoding: 'utf8', env: { ...process.env, COMMISSION_CONFIG: join(destination, 'commission.json'), G5_PILOT_CONFIG: pilot },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  await assert.rejects(lstat(chosen.database.bootstrap), { code: 'ENOENT' });
  assert.deepEqual(await readFile(pilot), before);
});

void test('#439 pilot replan fixture requires both generated grant operations', async t => {
  const root = await mkdtemp(join(tmpdir(), 'pol439-policy-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const destination = join(root, 'generated');
  await writeFile(input, JSON.stringify(decisions(root)));
  const result = generate(input, destination);
  assert.equal(result.status, 0, result.stderr);
  const { rolePolicy } = configSchema.parse(JSON.parse(await readFile(join(destination, 'pilot.json'), 'utf8')));
  const fixture = pilotReplanFixturePolicy(rolePolicy);
  const generated = new Set(rolePolicy.operations.map(row => row.operationId));
  assert.deepEqual(fixture.operations.filter(row => !generated.has(row.operationId))
    .map(row => row.operationId).sort(), ['replan.apply', 'replan.record_evidence']);
  for (const operation of ['usage.append', 'grant.issue_root'] as const) {
    assert.deepEqual(fixture.operations.find(row => row.operationId === operation),
      rolePolicy.operations.find(row => row.operationId === operation));
    assert.throws(() => pilotReplanFixturePolicy({ ...rolePolicy,
      operations: rolePolicy.operations.filter(row => row.operationId !== operation) }), new RegExp(operation, 'u'));
  }
});
