import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { rolePolicyDigest } from '../../src/contracts/policy.ts';
import type { PolicyRequest } from '../../src/contracts/policy.ts';
import { FileDenialJournal, genesis, Recovery } from '../../src/persistence/journal.ts';
import type { Denial } from '../../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { Connection, ConnectionPool } from '../../src/persistence/postgres.ts';
import { fixtureDeployment } from '../integration/pg-fixture.ts';
import { authenticate, epoch, gogo, productB, session } from '../contracts/fixtures.ts';

const principal = authenticate('owner').principal;
const resource = { scope: gogo, kind: 'goal', resourceId: 'policy-goal' } as const;
const request = { version: 1, operation: 'goal.create', resource, purpose: 'planning', correlationId: 'policy-create',
  grant: { grantId: 'create-grant', revision: 1, revokeEpoch: 1 } } as const satisfies PolicyRequest;
const binding = { kind: 'command', goalId: resource.resourceId, commandId: 'policy-command' } as const;
const grant = {
  ...request.grant, version: 1, kind: 'direct', grantor: principal.subject, grantee: principal.subject,
  granteeScope: gogo, issuedAt: '2020-01-01T00:00:00.000Z', expiresAt: '2050-01-01T00:00:00.000Z',
  capability: { version: 1, capabilityId: 'create-goal', resource, action: 'create', purpose: 'planning', exportAllowed: false },
  policyVersion: 'fixture-grants', delegationAllowed: false,
};

function fixture(options: { active?: boolean; failAllow?: boolean; failDenial?: boolean; failJournal?: boolean;
  dbDeployment?: typeof fixtureDeployment | null; deployment?: typeof fixtureDeployment; channel?: 'worker' } = {}) {
  const deployment = options.deployment ?? fixtureDeployment;
  const database = options.dbDeployment === undefined ? deployment : options.dbDeployment;
  const calls: { statement: string; args: unknown[] }[] = [];
  let leased = false;
  const signals: string[] = [];
  const pool: ConnectionPool = {
    end: () => Promise.resolve(),
    connect() {
      assert.equal(leased, false, 'the only connection must be released before recording a denial');
      leased = true;
      const db: Connection = {
        release() { leased = false; },
        query(statement, args = []) {
          calls.push({ statement, args });
          const rows: Record<string, unknown>[] = [];
          if (statement.includes('v2.lock_open_gate')) rows.push({ ready: true });
          if (statement.includes('v2.resolve_principal') && args[2] === scopeOfOwner) {
            rows.push({ scope_id: args[2], actor_id: principal.subject.actorId,
              principal_id: principal.subject.principalId, role: 'owner', epoch: String(epoch) });
          }
          if (statement.includes('v2.policy_facts')) rows.push({
            role: 'owner', active: options.active ?? true, epoch, purposes: ['planning'],
            privileges: ['command', 'goal_read'], environment_id: database?.environmentId ?? null,
            policy_digest: database && rolePolicyDigest(database.rolePolicy),
            now: new Date('2026-11-21T00:00:00Z'),
          });
          if (statement.includes('v2.policy_caller_grants')) rows.push({ body: grant });
          if ((statement.includes('v2.record_policy_allow') && options.failAllow)
              || (statement.includes('v2.record_policy_denial') && options.failDenial)) return Promise.reject(new Error('receipt_error'));
          return Promise.resolve({ rows, rowCount: rows.length });
        },
      };
      return Promise.resolve(db);
    },
  };
  const broker = new PrincipalBroker(pool, {
    head: () => options.failJournal ? Promise.reject(new Error('journal_unavailable')) : Promise.resolve(genesis),
  }, deployment, (credential: string) => Promise.resolve({
    channel: options.channel ?? 'cli', externalId: credential, sessionId: 'verified-session',
  }));
  return { pool, calls, broker, signals, gate: new PolicyGate(broker, code => signals.push(code)) };
}

const scopeOfOwner = scopeKey(gogo);
const owner = await fixture().broker.resolve('operator-account', gogo);

void test('PrincipalBroker resolves the verified external identity only in the explicitly selected scope', async () => {
  const f = fixture();
  const context = await f.broker.resolve('operator-account', gogo);
  assert.deepEqual(context.principal, owner.principal);
  assert.equal(context.sessionId, 'verified-session');
  const resolve = f.calls.find(entry => entry.statement.includes('v2.resolve_principal'));
  assert.deepEqual(resolve?.args, ['cli', sha256('operator-account'), scopeOfOwner]);
  await assert.rejects(f.broker.resolve('operator-account', productB), /invalid_principal_binding/);
  await assert.rejects(f.broker.resolve('operator-account', undefined as unknown as typeof gogo));
  assert.equal(f.calls.some(entry => JSON.stringify(entry.args).includes('operator-account')), false);
});

void test('PrincipalBroker binds Brain execution denials to the attempted subject without storing it', async () => {
  const f = fixture({ channel: 'worker' });
  const context = await f.broker.resolve('worker-account', gogo);
  const deniedSubject = { actorId: 'denied-actor', principalId: 'denied-principal' };
  const signal = new AbortController().signal;
  const call = { brain: 'test-brain', brainScope: gogo };
  for (const correlationId of ['denial-one', 'denial-two']) {
    await f.broker.recordBrainReadDenial(context, gogo, { ...call, correlationId }, 'invalid_principal_binding', signal, deniedSubject);
    assert.equal(f.calls.at(-1)?.statement, 'COMMIT');
  }
  const requestDigest = canonicalDigest({ version: 1, operation: 'evidence.read', purpose: 'reason', callerScope: gogo,
    resource: { scope: gogo, kind: 'brain', resourceId: call.brain }, grant: null, approval: null, expectedRevision: null, deniedSubject });
  const receipts = f.calls.filter(entry => entry.statement.includes('v2.record_policy_denial'))
    .map(entry => entry.args[0]);
  assert.deepEqual(receipts.map(row => {
    assert.ok(row && typeof row === 'object' && 'requestDigest' in row && 'correlationId' in row);
    return [row.correlationId, row.requestDigest];
  }), [['denial-one', requestDigest], ['denial-two', requestDigest]]);
  assert.doesNotMatch(JSON.stringify(receipts), /denied-actor|denied-principal/);
});

void test('I-ROOT-2 the runtime composition root opens separate policy, recovery and registry writer logins', async () => {
  const source = await readFile(new URL('../../src/persistence/policy.ts', import.meta.url), 'utf8');
  const root = source.slice(source.indexOf('export async function createPolicyPersistence'));
  assert.deepEqual([...root.matchAll(/open\(options\.connections\.(\w+),/g)].map(match => match[1]),
    ['app', 'runtimeAdmin', 'recovery', 'routeWriter', 'credentialWriter']);
  assert.equal([...root.matchAll(/\bopen\(/g)].length, 5);
  assert.match(root, /new RegistryRecovery\(principals, recovery, routeWriter, credentialWriter\)/);
  assert.equal([...root.matchAll(/\bpostgresPool\(/g)].length, 1);
  assert.doesNotMatch(root, /v2_provision/);
});

void test('PolicyGate brands an allowed operation after SQL verification and expires it when work ends', async () => {
  const f = fixture();
  let inspect: (() => void) | undefined;
  const check = f.gate.requireAuthorizedOperation;
  const result = await f.gate.authorize(owner, request, binding, async (sql, token, decision) => {
    assert.ok(decision.epoch);
    const epoch = decision.epoch;
    inspect = () => check(token, 'goal.create', resource, epoch);
    inspect();
    assert.throws(() => check({ ...token }, 'goal.create', resource, epoch), /invalid_authorized_operation/);
    assert.throws(() => JSON.stringify(token), /authorized_operation_not_serializable/);
    assert.ok(f.calls.some(entry => entry.statement.includes('v2.record_policy_allow')));
    await sql.query('write business row');
    return 'committed';
  });
  assert.equal(result, 'committed');
  assert.throws(() => inspect?.(), /invalid_authorized_operation/);
  assert.equal(f.calls.at(-1)?.statement, 'COMMIT');
});

void test('PolicyGate denies a truthy non-boolean recheck result', async () => {
  const f = fixture();
  const recheck = () => Promise.resolve('false' as unknown as boolean);
  await assert.rejects(f.gate.authorize(owner, request, binding, () => Promise.resolve(), { recheck }),
    (error: unknown) => error instanceof PolicyDenied && error.code === 'policy_sql_recheck_denied');
});

void test('I-RCPT stale membership rolls back even when the caller catches the denial', async () => {
  const f = fixture({ active: false });
  const work = f.broker.transactions.run(owner, { purpose: 'planning', action: 'read' }, async sql => {
    await sql.query('write business row');
    await assert.rejects(f.gate.authorizeIn(sql, owner, request, binding), PolicyDenied);
  });
  await assert.rejects(work, PolicyDenied);
  const deny = f.calls.findIndex(entry => entry.statement.includes('v2.record_policy_denial'));
  assert.ok(deny > f.calls.findIndex(entry => entry.statement === 'ROLLBACK'));
  assert.equal(f.calls[deny]?.args[2], 'invalid_or_stale_scope');
  assert.equal(f.calls.some(entry => entry.statement.includes('v2.record_policy_allow')), false);
  assert.equal(f.calls.filter(entry => entry.statement === 'COMMIT').length, 1, 'only the denial transaction commits');
});

void test('I-AVL denies with an unreadable journal or missing deployment and rolls back on receipt failure', async () => {
  const noJournal = fixture({ failJournal: true });
  const missingDeployment = fixture({ dbDeployment: null });
  const noReceipt = fixture({ failAllow: true });
  const forbidden = () => assert.fail('policy ran business work');
  await assert.rejects(noJournal.gate.authorize(owner, request, binding, forbidden), /journal_unavailable/);
  await assert.rejects(missingDeployment.gate.authorize(owner, request, binding, forbidden), PolicyDenied);
  assert.equal(missingDeployment.calls.find(entry => entry.statement.includes('v2.record_policy_denial'))?.args[2], 'environment_mismatch');
  await assert.rejects(noReceipt.gate.authorize(owner, request, binding, forbidden), /policy_receipt_unavailable/);
  assert.deepEqual(noReceipt.signals, ['policy_receipt_unavailable']);
  assert.equal(noReceipt.calls.at(-1)?.statement, 'ROLLBACK');
});

void test('PolicyGate signals a missing denial receipt and keeps the caller denied', async () => {
  const f = fixture({ active: false, failDenial: true });
  await assert.rejects(f.gate.authorize(owner, request, binding, () => assert.fail('policy ran business work')), PolicyDenied);
  assert.deepEqual(f.signals, ['policy_receipt_unavailable']);
});

void test('PolicyGate rejects a missing binding and short-circuits foreign resources before authority reads', async () => {
  const f = fixture();
  const joined = (input: PolicyRequest, shape: typeof binding) => f.broker.transactions.run(owner,
    { purpose: 'planning', action: 'read' }, sql => f.gate.authorizeIn(sql, owner, input, shape, {
      load: () => assert.fail('foreign authority lookup'),
    }));
  await assert.rejects(joined(request, undefined as unknown as typeof binding), PolicyDenied);
  assert.equal(f.calls.find(entry => entry.statement.includes('v2.record_policy_denial'))?.args[2], 'policy_binding_required');
  f.calls.length = 0;
  await assert.rejects(joined({ ...request, resource: { ...resource, scope: productB } }, binding), PolicyDenied);
  assert.equal(f.calls.some(entry => entry.statement.includes('v2.policy_caller_grants')), false);
  assert.equal(f.calls.find(entry => entry.statement.includes('v2.record_policy_denial'))?.args[2], 'cross_scope_resource');
});

void test('I-REV-3 Recovery authorizes new work once and requires its durable receipt on pending retries', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'policy-revoke-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const ledger = join(directory, 'journal');
  await mkdir(ledger);
  const journal = new FileDenialJournal(ledger, join(directory, 'head.json'), Buffer.alloc(32, 1));
  await journal.initialize();
  let stopBeforeAppend = true;
  const recoveryGate = { is_open: true, pending: null as Denial | null, watermark: 0, head: genesis.hash, restore_required: false };
  let authorized = false;
  let authorizeCalls = 0;
  let hasReceipt = false;
  const projection: Record<string, unknown>[] = [];
  const pool: ConnectionPool = {
    end: () => Promise.resolve(),
    connect: () => Promise.resolve({
      release() {},
      query(statement, args = []) {
        let rows: Record<string, unknown>[] = [];
        if (statement.startsWith('SELECT watermark, head')) rows = [{ ...recoveryGate }];
        if (statement.includes('v2.has_pending_revocation_receipt')) rows = [{ authorized: hasReceipt }];
        if (statement.startsWith('UPDATE v2.recovery_gate SET is_open=false')) {
          recoveryGate.is_open = false;
          recoveryGate.pending = args[0] as Denial;
        }
        if (statement.startsWith('INSERT INTO v2.denials')) {
          const [sequence, command_id, scope_id, kind, brain_id, target_id, entry_hash] = args;
          projection.push({ sequence, command_id, scope_id, kind, brain_id, target_id, entry_hash });
        }
        if (statement.startsWith('UPDATE v2.recovery_gate SET watermark')) {
          recoveryGate.watermark = Number(args[0]);
          recoveryGate.head = String(args[1]);
        }
        if (statement.includes('FROM v2.denials ORDER BY sequence')) rows = projection;
        if (statement.startsWith('UPDATE v2.recovery_gate SET is_open=true')) {
          recoveryGate.pending = null;
          recoveryGate.is_open = true;
        }
        return Promise.resolve({ rows, rowCount: rows.length });
      },
    }),
  };
  const recovery = new Recovery(pool, {
    head: () => journal.head(), read: () => journal.read(),
    append: (denial, expected) => stopBeforeAppend
      ? Promise.reject(new Error('before_append')) : journal.append(denial, expected),
  });
  const denial = { commandId: 'policy-revoke', scope: gogo, targetId: 'test-grant', kind: 'revoke_grant' } as const;
  const apply = () => recovery.apply(denial, () => {
    authorizeCalls++;
    if (!authorized) return Promise.reject(new Error('revoke_not_authorized'));
    hasReceipt = true;
    return Promise.resolve();
  });
  await assert.rejects(apply(), /revoke_not_authorized/);
  assert.equal(recoveryGate.is_open, true);
  assert.deepEqual(await journal.head(), genesis);
  authorized = true;
  await assert.rejects(apply(), /before_append/);
  assert.equal(recoveryGate.is_open, false);
  assert.equal(hasReceipt, true);

  authorized = false;
  hasReceipt = false;
  stopBeforeAppend = false;
  await assert.rejects(apply(), /recovery_required/);
  assert.deepEqual(await journal.head(), genesis);
  hasReceipt = true;
  await apply();
  await apply();
  assert.equal(authorizeCalls, 2);
  assert.equal(projection.length, 1);
  assert.equal(recoveryGate.is_open, true);
  assert.deepEqual(await journal.head(), { sequence: 1, hash: recoveryGate.head });
});

const tenantRead = { purpose: 'planning', action: 'read' } as const;
for (const channel of ['cli', 'api', 'gogo_telegram', 'worker'] as const) {
  void test(`G4S3-F-02 rejects an unresolved ${channel} context before tenant SQL`, async () => {
    const f = fixture();
    const verified = { channel, externalId: '4', sessionId: 'test-session',
      ...(channel === 'gogo_telegram' && { telegram: { botId: '1', chatId: '2', topicId: '3', userId: '4' } }) };
    const context = createTrustedAdapter(() => ({ ...session(principal.subject, gogo, 'owner'), channel,
      telegram: verified.telegram,
    }), gogo)(undefined);
    const forbidden = () => assert.fail('unresolved context received tenant SQL');
    await assert.rejects(f.broker.transactions.run(context, tenantRead, forbidden), /invalid_principal_binding/);
    await withConnection(f.pool, client => transaction(client, async sql => {
      await assert.rejects(f.broker.bind(sql, context, tenantRead, genesis), /invalid_principal_binding/);
      await assert.rejects(f.broker.join(sql, context, tenantRead.purpose, tenantRead.action), /invalid_principal_binding/);
    }));
    assert.equal(f.calls.some(entry => entry.statement.includes('set_config')), false);

    const resolver = new PrincipalBroker(f.pool, { head: () => Promise.resolve(genesis) }, fixtureDeployment,
      () => Promise.resolve(verified), gogo);
    const resolved = await resolver.resolve('credential', gogo);
    assert.equal(await f.broker.transactions.run(resolved, tenantRead, () => Promise.resolve(resolved.channel)), channel);
  });
}

for (const dbDeployment of [null, { ...fixtureDeployment, environmentId: 'other-environment' },
  { ...fixtureDeployment, rolePolicy: { ...fixtureDeployment.rolePolicy, policyId: 'other-policy' } }]) {
  void test(`G4S3-F-02 resolve checks database deployment ${dbDeployment?.environmentId}/${dbDeployment?.rolePolicy.policyId}`, async () => {
    const f = fixture({ dbDeployment });
    await assert.rejects(f.broker.resolve('operator-account', gogo), /invalid_principal_binding/);
    assert.equal(f.calls.at(-1)?.statement, 'ROLLBACK');
  });
}

void test('G4S3-F-02 a context resolved by one deployment is refused by a broker of another deployment', async () => {
  const a = fixture();
  const context = await a.broker.resolve('operator-account', gogo);
  // Deployment B is consistent in its own database, so only the context's origin can tell the two apart.
  const b = fixture({ deployment: { ...fixtureDeployment, rolePolicy: { ...fixtureDeployment.rolePolicy, policyId: 'other-role-policy' } } });
  const forbidden = () => assert.fail('broker B ran work for a context it never authenticated');
  await assert.rejects(b.gate.authorize(context, request, binding, forbidden), /invalid_principal_binding/);
  await assert.rejects(b.broker.transactions.run(context, { purpose: 'planning', action: 'read' }, forbidden), /invalid_principal_binding/);
  // The resolving broker and a broker of the same deployment still accept it.
  assert.equal(await a.gate.authorize(context, request, binding, () => Promise.resolve('ran')), 'ran');
  const sameDeployment = new PolicyGate(new PrincipalBroker(a.pool, { head: () => Promise.resolve(genesis) }, fixtureDeployment,
    () => assert.fail('not called')));
  assert.equal(await sameDeployment.authorize(context, request, binding, () => Promise.resolve('ran')), 'ran');
});

void test('G4S3-F-05 a transaction bound to another purpose gets a recorded refusal under its own identity', async () => {
  const f = fixture();
  let caught: unknown;
  const work = f.broker.transactions.run(owner, { purpose: 'reason', action: 'read' }, async sql => {
    await sql.query('write business row');
    await f.gate.authorizeIn(sql, owner, request, binding).catch((error: unknown) => { caught = error; });
  });
  await assert.rejects(work, PolicyDenied);
  assert.ok(caught instanceof PolicyDenied, 'the caller receives PolicyDenied, not an internal error');
  const deny = f.calls.findIndex(entry => entry.statement.includes('v2.record_policy_denial'));
  assert.ok(deny > f.calls.findIndex(entry => entry.statement === 'ROLLBACK'), 'the refusal is written after the rollback');
  assert.equal(f.calls[deny]?.args[2], 'policy_transaction_binding_mismatch');
  assert.equal((f.calls[deny]?.args[0] as { decisionId: string }).decisionId, caught.decisionId);
  assert.equal(f.calls.some(entry => entry.statement.includes('v2.record_policy_allow')), false);
});

void test('G4S3-F-04 PolicyGate names the operation, not a privilege, when it reads caller grants', async () => {
  const f = fixture();
  await f.gate.authorize(owner, request, binding, () => Promise.resolve());
  const read = f.calls.find(entry => entry.statement.includes('v2.policy_caller_grants'));
  assert.equal(read?.args.length, 7);
  assert.equal(read?.args.at(-1), 'goal.create');
});
