import { restoreEmptyFixture } from './brain-inventory-fixture.ts';
import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant, GrantRef, Resource } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { PolicyRequest } from '../../src/contracts/policy.ts';
import type { Scope } from '../../src/contracts/scope.ts';
import { Recovery } from '../../src/persistence/journal.ts';
import type { Denial, DenialJournal } from '../../src/persistence/journal.ts';
import { PolicyAdmin, PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { fixtureDeployment, provision, seedDeployment, storeGrant } from './pg-fixture.ts';
import { gogo, organization, personal, productB } from '../contracts/fixtures.ts';

const planning = { purpose: 'planning', action: 'read' } as const;
const reason = { purpose: 'reason', action: 'read' } as const;
const goalId = 's3-receipt-goal';
const goalResource = { scope: gogo, kind: 'goal', resourceId: goalId } as const;
const brain = { scope: gogo, kind: 'brain', resourceId: 'brain' } as const;

function ref(grant: Grant): GrantRef {
  return { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch };
}

function direct(label: string, grantor: TenantContext, grantee: TenantContext, resource: Resource = brain,
  action = 'read', purpose: string = reason.purpose): Extract<Grant, { kind: 'direct' }> {
  return {
    version: 1, kind: 'direct', grantId: label, revision: 1, revokeEpoch: 1, policyVersion: 'pg-policy-fixture',
    grantor: grantor.principal.subject, grantee: grantee.principal.subject, granteeScope: grantee.principal.scope,
    capability: { version: 1, capabilityId: 'policy-fixture', resource, action, purpose, exportAllowed: false },
    issuedAt: '2020-01-01T00:00:00.000Z', expiresAt: '2300-01-01T00:00:00.000Z', delegationAllowed: false,
  };
}

export function policyPool(pool: ConnectionPool, query: (sql: Sql, statement: string, args?: unknown[]) => ReturnType<Sql['query']>): ConnectionPool {
  return {
    end: () => Promise.resolve(),
    async connect() {
      const client = await pool.connect();
      return { ...client, query: (statement, args) => query(client, statement, args) };
    },
  };
}

async function sqlMutant(db: ConnectionPool, signature: string, mutate: (source: string) => string, check: () => Promise<void>) {
  const source = await withConnection(db, async sql => {
    const result = await sql.query('SELECT pg_get_functiondef($1::regprocedure) AS source', [signature]);
    const definition = result.rows[0]?.source;
    assert.equal(typeof definition, 'string');
    return String(definition);
  });
  const changed = mutate(source);
  assert.notEqual(changed, source, 'the mutant must change the actual PostgreSQL definition');
  await withConnection(db, sql => sql.query(changed));
  try {
    await check();
  } finally {
    await withConnection(db, sql => sql.query(source));
  }
}

type Fixture = {
  db: ConnectionPool;
  app: ConnectionPool;
  mutation: ConnectionPool;
  recoveryPool: ConnectionPool;
  inventoryVerifier: ConnectionPool;
  journal: DenialJournal;
  personalOwner: TenantContext;
  seedGoal(): Promise<void>;
};

export async function policyServiceCases(t: TestContext, f: Fixture) {
  const { db, app, mutation, recoveryPool, inventoryVerifier, journal } = f;
  const verify = (credential: string) => Promise.resolve({ channel: 'cli' as const, externalId: credential, sessionId: credential });
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, verify);
  const gate = new PolicyGate(principals);
  const recovery = new Recovery(recoveryPool, journal);
  const admin = new PolicyAdmin(principals, mutation, recovery);
  await restoreEmptyFixture(recoveryPool, inventoryVerifier, journal);

  async function member(label: string, scope: Scope = gogo, role: TenantContext['principal']['role'] = 'owner',
    privileges = ['command', 'goal_read', 'read'], bind = true) {
    await provision(db, async sql => {
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,$3,1,$4,$5)`, [scopeKey(scope), label, role, ['access-control', 'reason', 'planning'], privileges]);
      if (bind) await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
        VALUES ('cli',$1,$2,$3,$2,1,true)`, [sha256(label), label, scopeKey(scope)]);
    });
  }
  async function deactivate(context: TenantContext, active: boolean) {
    await provision(db, async sql => {
      await sql.query('UPDATE v2.memberships SET epoch=epoch+1, active=$3 WHERE scope_id=$1 AND principal_id=$2',
        [scopeKey(context.principal.scope), context.principal.subject.principalId, active]);
    });
  }
  async function rows(sql: string, args: unknown[] = []) {
    return withConnection(db, async client => (await client.query(sql, args)).rows);
  }
  const decisions = (label: string) => rows('SELECT outcome,code,scope_id,command_id,grant_id,decision_id FROM v2.policy_decisions WHERE correlation_id=$1', [label]);
  const mutationState = async (label: string) => (await rows(`SELECT
    (SELECT count(*)::int FROM v2.grants WHERE grant_id=$1) AS grants,
    (SELECT count(*)::int FROM v2.grant_epochs WHERE grant_id=$1) AS epochs,
    (SELECT count(*)::int FROM v2.policy_decisions WHERE correlation_id=$1 AND outcome='allow') AS allows,
    (SELECT count(*)::int FROM v2.policy_decisions WHERE correlation_id=$1 AND outcome='deny') AS denies`, [label]))[0];
  async function denied(label: string, code: string, run: Promise<unknown>) {
    let id: string | undefined;
    await assert.rejects(run, (error: unknown) => {
      assert.ok(error instanceof PolicyDenied);
      id = error.decisionId;
      return error.message === 'denied';
    });
    const receipts = await decisions(label);
    assert.equal(receipts.length, 1);
    assert.deepEqual([receipts[0]?.outcome, receipts[0]?.code, receipts[0]?.decision_id], ['deny', code, id]);
  }

  await member('s3-owner');
  const owner = await principals.resolve('s3-owner', gogo);
  await member('s3-b-owner', productB);
  const bOwner = await principals.resolve('s3-b-owner', productB);

  await t.test('G4S3-F-02 a valid database identity cannot be resolved or rebound under another deployment', async () => {
    for (const deployment of [{ ...fixtureDeployment, environmentId: 'other-environment' },
      { ...fixtureDeployment, rolePolicy: { ...fixtureDeployment.rolePolicy, policyId: 'other-policy' } }]) {
      const other = new PrincipalBroker(app, journal, deployment, verify);
      await assert.rejects(other.resolve('s3-owner', gogo), /invalid_principal_binding/);
      await assert.rejects(other.transactions.run(owner, planning, () => assert.fail('foreign deployment received SQL')),
        /invalid_principal_binding/);
    }
    assert.equal(await principals.transactions.run(owner, planning, async sql =>
      (await sql.query("SELECT v2.binding('command') AS allowed")).rows[0]?.allowed), true);
  });

  await t.test('I-ROOT-1 and I-BIND-1 scope Owners provision live identities before any Goal exists', async () => {
    assert.deepEqual(await rows('SELECT 1 FROM v2.goals'), []);
    await member('s3-company-owner', organization);
    const companyOwner = await principals.resolve('s3-company-owner', organization);
    for (const [label, issuer, resource] of [
      ['s3-gogo-root', owner, brain], ['s3-b-root', bOwner, { ...brain, scope: productB }],
      ['s3-company-root', companyOwner, { ...brain, scope: organization }],
      ['s3-personal-root', f.personalOwner, { ...brain, scope: personal }],
    ] as const) {
      await admin.issueRootGrant(issuer, direct(label, issuer, issuer, resource), label);
      assert.deepEqual(await mutationState(label), { grants: 1, epochs: 1, allows: 1, denies: 0 });
    }
    await denied('s3-foreign-root', 'cross_scope_resource',
      admin.issueRootGrant(bOwner, direct('s3-foreign-root', bOwner, owner), 's3-foreign-root'));
    assert.deepEqual(await mutationState('s3-foreign-root'), { grants: 0, epochs: 0, allows: 0, denies: 1 });

    await member('s3-viewer', gogo, 'employee', ['goal_read'], false);
    await member('s3-named-admin', gogo, 'admin', ['command'], false);
    const identity = (name: string, namedBy: string | null = null) => ({
      version: 1 as const, channel: 'cli' as const, scope: gogo, externalDigest: sha256(name),
      actorId: name, principalId: name, epoch: 1, active: true, namedBy,
    });
    await denied('s3-admin-unnamed', 'identity_binding_not_authorized',
      admin.bindIdentity(owner, identity('s3-named-admin'), 's3-admin-unnamed'));
    await admin.bindIdentity(owner, identity('s3-named-admin', 'owner-decision'), 's3-admin-named');
    await admin.bindIdentity(owner, identity('s3-viewer'), 's3-bind-viewer');
    await denied('s3-duplicate', 'ambiguous_legacy_grant', admin.bindIdentity(owner,
      { ...identity('s3-named-admin', 'owner-decision'), externalDigest: sha256('s3-viewer') }, 's3-duplicate'));
    await assert.rejects(principals.resolve('s3-viewer', productB), /invalid_principal_binding/);
    assert.equal((await principals.resolve('s3-named-admin', gogo)).principal.role, 'admin');
    const viewer = await principals.resolve('s3-viewer', gogo);
    const grant = direct('s3-viewer-read', owner, viewer, goalResource, 'read', 'planning');
    await provision(db, sql => storeGrant(sql, grant, owner));
    await gate.authorize(viewer, { version: 1, operation: 'goal.read', resource: goalResource,
      grant: ref(grant), purpose: 'planning', correlationId: 's3-viewer-read' }, { kind: 'read' }, () => Promise.resolve());
    await denied('s3-viewer-command', 'role_not_allowed', gate.authorize(viewer, {
      version: 1, operation: 'goal.create', resource: goalResource, purpose: 'planning', correlationId: 's3-viewer-command',
    }, { kind: 'command', goalId, commandId: 's3-viewer-command' }, () => assert.fail('viewer ran a command')));
  });

  await f.seedGoal();
  const createGrant = direct('s3-create-capability', owner, owner, goalResource, 'create', 'planning');
  await provision(db, sql => storeGrant(sql, createGrant, owner));
  const command = (label: string) => ({
    request: { version: 1, operation: 'goal.create', purpose: 'planning', resource: goalResource, grant: ref(createGrant),
      correlationId: label } as const satisfies PolicyRequest,
    binding: { kind: 'command', goalId, commandId: label } as const,
  });
  const inbox = (sql: Sql, label: string) => sql.query(`INSERT INTO v2.inbox
    (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
    VALUES ($1,$2,$3,$3,'s3-owner','s3-owner',$4,'{}')`, [scopeKey(gogo), goalId, label, sha256(label)]);
  const inboxCount = async (label: string) => (await rows('SELECT command_id FROM v2.inbox WHERE command_id=$1', [label])).length;
  const readRequest = (label: string, grant: Grant) => ({ version: 1, operation: 'evidence.read', purpose: reason.purpose,
    resource: grant.capability.resource, grant: ref(grant), correlationId: label } as const);
  const readThrough = (label: string, grant: Grant, who = owner, entry = gate) =>
    entry.authorize(who, readRequest(label, grant), { kind: 'read' }, async sql =>
      (await sql.query('SELECT brain_id FROM v2.brains WHERE brain_id=$1 AND scope_id=$2', ['brain', scopeKey(gogo)])).rowCount);

  await t.test('I-RCPT-1/2/4 linked receipts share the business commit and refused targets stay in the caller scope', async () => {
    const committed = command('s3-commit');
    await principals.transactions.run(owner, planning, async sql => {
      await gate.authorizeIn(sql, owner, committed.request, committed.binding);
      await inbox(sql, committed.binding.commandId);
    });
    assert.equal(await inboxCount('s3-commit'), 1);
    assert.deepEqual((await decisions('s3-commit')).map(row => [row.outcome, row.command_id]), [['allow', 's3-commit']]);

    const rolledBack = command('s3-rollback');
    await assert.rejects(gate.authorize(owner, rolledBack.request, rolledBack.binding, async sql => {
      await inbox(sql, rolledBack.binding.commandId);
      throw new Error('abort_business_write');
    }), /abort_business_write/);
    assert.equal(await inboxCount('s3-rollback'), 0);
    assert.deepEqual(await decisions('s3-rollback'), []);

    const unlinked = command('s3-unlinked');
    const proveLinkRequired = (label: string) => {
      const check = command(label);
      return assert.rejects(gate.authorize(owner, check.request, check.binding, () => Promise.resolve()), /policy_allow_unlinked/);
    };
    await proveLinkRequired(unlinked.binding.commandId);
    assert.deepEqual(await decisions('s3-unlinked'), []);

    const foreign = command('s3-foreign');
    const rawTarget = 's3-foreign-private-identifier';
    await denied('s3-foreign', 'cross_scope_resource', gate.authorize(bOwner,
      { ...foreign.request, resource: { ...goalResource, resourceId: rawTarget } }, foreign.binding,
      () => assert.fail('cross-scope work ran')));
    const receipt = async (who: TenantContext, label: string) => principals.transactions.run(who, planning, async sql =>
      (await sql.query('SELECT * FROM v2.policy_decisions WHERE correlation_id=$1', [label])).rows);
    assert.deepEqual(await receipt(owner, 's3-foreign'), []);
    assert.deepEqual(await receipt(bOwner, 's3-commit'), []);
    const own = await receipt(bOwner, 's3-foreign');
    assert.equal(own.length, 1);
    assert.equal(own[0]?.scope_id, scopeKey(productB));
    assert.equal(JSON.stringify(own).includes(rawTarget), false);
    for (const active of [true, false]) {
      const label = active ? 's3-stale-epoch' : 's3-inactive';
      await member(label);
      const stale = await principals.resolve(label, gogo);
      await deactivate(stale, active);
      const commandInput = command(label);
      await denied(label, 'invalid_or_stale_scope', gate.authorize(stale, commandInput.request, commandInput.binding,
        () => assert.fail('stale membership ran work')));
      if (!active) {
        const safeReceipt = (label: string) => ({ decisionId: sha256(label), requestDigest: sha256(label + ':request'),
          targetDigest: sha256(label + ':target'), correlationId: label });
        const proveAllowRefused = (label: string) => assert.rejects(principals.transactions.run(stale, planning, sql =>
          sql.query('SELECT v2.record_policy_allow($1,$2,$3,$4,$5)',
            [safeReceipt(label), 'goal.read', 'goal_read', { kind: 'read' }, null])), /policy_allow_not_authorized/);
        const proveDenialOnly = async (label: string) => {
          await principals.transactions.run(stale, planning, sql => sql.query('SELECT v2.record_policy_denial($1,$2,$3,$4)',
            [safeReceipt(label), 'goal.read', 'invalid_or_stale_scope', null]));
          assert.deepEqual((await decisions(label)).map(row => row.outcome), ['deny']);
        };
        await proveAllowRefused('s3-inactive-raw-allow');
        await proveDenialOnly('s3-inactive-raw-deny');
        await sqlMutant(db, 'v2.record_policy_allow(jsonb,text,text,jsonb,jsonb)', source =>
          source.replace('v2.binding(privilege) IS NOT TRUE OR ', ''), async () => {
          await assert.rejects(proveAllowRefused('s3-inactive-allow-mutant'), assert.AssertionError);
          assert.equal((await decisions('s3-inactive-allow-mutant'))[0]?.outcome, 'allow');
        });
        await sqlMutant(db, 'v2.record_policy_denial(jsonb,text,text,jsonb)', source =>
          source.replace("'deny', code, NULL, grant_ref", "'allow', code, '{\"kind\":\"read\"}'::jsonb, grant_ref"), async () => {
          await assert.rejects(proveDenialOnly('s3-inactive-deny-mutant'), assert.AssertionError);
          assert.equal((await decisions('s3-inactive-deny-mutant'))[0]?.outcome, 'allow');
        });
      }
    }

    // T-11b: the same positive rejection proof must fail when the deferred link function stops checking.
    await sqlMutant(db, 'v2.check_policy_allow_link()', source =>
      source.replace("RAISE EXCEPTION 'policy_allow_unlinked' USING ERRCODE = '23514';", 'NULL;'),
      async () => {
        await assert.rejects(proveLinkRequired('s3-mutant-unlinked'), assert.AssertionError);
        assert.equal((await decisions('s3-mutant-unlinked'))[0]?.outcome, 'allow');
      });
  });

  await t.test('I-AVL-1 unreadable journal, missing deployment and receipt write failure close the gate to work', async () => {
    const brokenJournal = new PrincipalBroker(app, { head: () => Promise.reject(new Error('journal_unavailable')) },
      fixtureDeployment, verify);
    const unavailable = command('s3-journal');
    await assert.rejects(new PolicyGate(brokenJournal).authorize(owner, unavailable.request, unavailable.binding,
      () => assert.fail('journal failure allowed work')), /journal_unavailable/);
    assert.equal(await inboxCount('s3-journal'), 0);
    assert.deepEqual(await decisions('s3-journal'), []);

    await withConnection(db, sql => sql.query('DELETE FROM v2.deployment'));
    try {
      const noDeployment = command('s3-no-deployment');
      await denied('s3-no-deployment', 'environment_mismatch', gate.authorize(owner, noDeployment.request, noDeployment.binding,
        () => assert.fail('missing deployment allowed work')));
      assert.equal(await inboxCount('s3-no-deployment'), 0);
      assert.equal(await principals.transactions.run(owner, planning, async sql =>
        (await sql.query('SELECT 1 FROM v2.goals')).rowCount), 0);
    } finally {
      await seedDeployment(db);
    }

    const signals: string[] = [];
    const failedPool = policyPool(app, (sql, statement, args) => statement.includes('v2.record_policy_allow')
      ? Promise.reject(new Error('injected receipt write failure')) : sql.query(statement, args));
    const broken = new PrincipalBroker(failedPool, journal, fixtureDeployment, verify);
    const noReceipt = new PolicyGate(broken, code => signals.push(code));
    const unavailableReceipt = command('s3-no-receipt');
    await assert.rejects(broken.transactions.run(owner, planning, async sql => {
      await inbox(sql, 's3-no-receipt');
      await noReceipt.authorizeIn(sql, owner, unavailableReceipt.request, unavailableReceipt.binding);
    }), /policy_receipt_unavailable/);
    assert.equal(await inboxCount('s3-no-receipt'), 0);
    assert.deepEqual(await decisions('s3-no-receipt'), []);
    assert.deepEqual(signals, ['policy_receipt_unavailable']);
  });

  await t.test('G4S3-F-04 policy_caller_grants derives the privilege from the operation under v2_app', async () => {
    const agent = { scope: gogo, kind: 'agent', resourceId: 'reviewer' } as const;
    const read = (who: TenantContext, held: Grant, operation: string) => principals.transactions.run(who, reason, async sql =>
      (await sql.query('SELECT body FROM v2.policy_caller_grants($1,$2,$3,$4,$5,$6,$7)', [scopeKey(gogo), held.grantId,
        held.revision, held.revokeEpoch, agent.kind, agent.resourceId, operation])).rowCount);
    await member('s3-agent-dispatcher', gogo, 'specialist', ['dispatch']);
    await member('s3-goal-reader', gogo, 'employee', ['goal_read']);
    const dispatcher = await principals.resolve('s3-agent-dispatcher', gogo);
    const reader = await principals.resolve('s3-goal-reader', gogo);
    const dispatcherGrant = direct('s3-agent-dispatcher-use', owner, dispatcher, agent, 'use');
    const readerGrant = direct('s3-goal-reader-use', owner, reader, agent, 'use');
    await provision(db, async sql => {
      await storeGrant(sql, dispatcherGrant, owner);
      await storeGrant(sql, readerGrant, owner);
    });
    assert.equal(await read(dispatcher, dispatcherGrant, 'agent.use'), 1, 'positive control: dispatch membership reads its grant');
    assert.equal(await read(reader, readerGrant, 'agent.use'), 0, 'goal_read membership reads an agent.use grant');
    assert.equal(await read(reader, readerGrant, 'goal.read'), 0, 'an operation of another action or kind reads the grant');
    assert.equal(await read(dispatcher, dispatcherGrant, 'not.registered'), 0);
  });

  await t.test('I-DLG-1/2 and I-REV-1 delegation attenuates the parent and revocation invalidates children', async () => {
    await member('s3-delegator', gogo, 'employee');
    const delegator = await principals.resolve('s3-delegator', gogo);
    const parent = { ...direct('s3-parent', owner, delegator), delegationAllowed: true };
    await provision(db, sql => storeGrant(sql, parent, owner));
    const child = (label: string): Extract<Grant, { kind: 'delegated' }> =>
      ({ ...direct(label, delegator, owner), kind: 'delegated', parent: ref(parent) });
    await admin.delegate(delegator, child('s3-child'), 's3-child');
    assert.deepEqual(await mutationState('s3-child'), { grants: 1, epochs: 1, allows: 1, denies: 0 });

    const signature = 'v2.delegate_grant(jsonb,bigint,text,jsonb)';
    const checks = [
      { name: 'non-grantee', who: owner, body: child,
        mutant: (source: string) => source.replace(/OR \(child\.grantor_actor::text, child\.grantor_principal::text\) IS DISTINCT FROM [^\n]+\n/, '') },
      { name: 'action', who: delegator, body: (label: string) => ({ ...child(label), capability: { ...parent.capability, action: 'export' } }),
        mutant: (source: string) => source.replace('child.action, ', '').replace('parent.action, parent.purpose, parent.approval_goal_id', 'parent.purpose, parent.approval_goal_id') },
      { name: 'resource', who: delegator, body: (label: string) => ({
        ...child(label), capability: { ...parent.capability, resource: { ...brain, resourceId: 'another-brain' } },
      }), mutant: (source: string) => source.replace('child.resource_id, ', '')
        .replace(/parent\.resource_id,\s+(parent\.action, parent\.purpose, parent\.approval_goal_id)/, '$1') },
      { name: 'export', who: delegator, body: (label: string) => ({ ...child(label), capability: { ...parent.capability, exportAllowed: true } }),
        mutant: (source: string) => source.replace(' OR (child.export_allowed AND NOT parent.export_allowed)', '') },
      { name: 'expiry', who: delegator, body: (label: string) => ({ ...child(label), expiresAt: '2301-01-01T00:00:00.000Z' }),
        mutant: (source: string) => source.replace(' OR child.expires_at > parent.expires_at', '') },
    ];
    for (const { name, who, body, mutant } of checks) {
      const label = 's3-dlg-' + name;
      const proveDenied = (id: string) => denied(id, 'delegation_not_attenuated', admin.delegate(who, body(id), id));
      await proveDenied(label);
      assert.deepEqual(await mutationState(label), { grants: 0, epochs: 0, allows: 0, denies: 1 });
      await sqlMutant(db, signature, mutant, async () => {
        await assert.rejects(proveDenied(label + '-mutant'), assert.AssertionError);
        assert.deepEqual(await mutationState(label + '-mutant'), { grants: 1, epochs: 1, allows: 1, denies: 0 });
      });
    }

    const delegated = child('s3-child');
    assert.equal(await readThrough('s3-read-before-revoke', delegated), 1);
    await admin.revoke(owner, { grant: ref(parent), resource: brain }, 's3-revoke-parent');
    const proveRevoked = (label: string) => denied(label, 'grant_invalid_or_expired', readThrough(label, delegated));
    await proveRevoked('s3-read-after-revoke');
    assert.equal((await rows('SELECT revoke_epoch FROM v2.grant_epochs WHERE grant_id=$1', [parent.grantId]))[0]?.revoke_epoch, '1');
    assert.equal((await decisions('s3-read-before-revoke'))[0]?.outcome, 'allow', 'historical receipt survives revocation');
    // G4S3-F-06 / I-RCPT-3: the Owner re-reads the historical receipts through its own tenant connection after the grant
    // is revoked and the Goal is fenced. The S3 fixture has no plan; the plan-level material replan re-run is S4a's.
    assert.equal((await rows(`UPDATE v2.goal_heads SET workflow_fenced=true WHERE scope_id=$1 AND goal_id=$2
      RETURNING workflow_fenced`, [scopeKey(gogo), goalId]))[0]?.workflow_fenced, true);
    const ownerReads = await principals.transactions.run(owner, planning, async sql => (await sql.query(`SELECT correlation_id,outcome
      FROM v2.policy_decisions WHERE correlation_id IN ('s3-read-before-revoke','s3-commit') ORDER BY correlation_id`)).rows);
    assert.deepEqual(ownerReads, [{ correlation_id: 's3-commit', outcome: 'allow' },
      { correlation_id: 's3-read-before-revoke', outcome: 'allow' }], 'Owner tenant read of fenced historical receipts');
    const live = 'v2.live_grant(text,text,bigint,bigint,text,text,text,text,text,text,text,text,text,text,text,text)';
    await sqlMutant(db, live, source => source.replace(/AND NOT EXISTS \(SELECT 1 FROM v2\.denials d[\s\S]*?g\.grant_id\)\)/, ''),
      async () => {
        await assert.rejects(proveRevoked('s3-read-revoked-mutant'), assert.AssertionError);
        assert.equal((await decisions('s3-read-revoked-mutant'))[0]?.outcome, 'allow');
      });
  });

  await t.test('I-REV-3 PolicyAdmin retries across all three durable boundaries and fails closed without authority', async () => {
    for (const point of ['before-append', 'after-append', 'before-reopen'] as const) {
      const label = 's3-' + point;
      await member(label + '-grantor', gogo, 'employee');
      const grantor = await principals.resolve(label + '-grantor', gogo);
      const grant = direct(label + '-grant', grantor, owner);
      await provision(db, sql => storeGrant(sql, grant, grantor));
      assert.equal(await readThrough(label + '-before', grant), 1);
      let fault: typeof point | undefined = point;
      const interruptedJournal: DenialJournal = {
        head: () => journal.head(), read: () => journal.read(),
        async append(denial, expected) {
          if (fault === 'before-append') throw new Error('stop_before_append');
          const result = await journal.append(denial, expected);
          if (fault === 'after-append') throw new Error('stop_after_append');
          return result;
        },
      };
      const interruptedRecovery = policyPool(recoveryPool, (sql, statement, args) => {
        if (fault === 'before-reopen' && statement.startsWith('UPDATE v2.recovery_gate SET is_open=true')) {
          return Promise.reject(new Error('stop_before_reopen'));
        }
        return sql.query(statement, args);
      });
      const retrying = new PolicyAdmin(principals, mutation, new Recovery(interruptedRecovery, interruptedJournal));
      const revoke = () => retrying.revoke(grantor, { grant: ref(grant), resource: brain }, label);
      const before = await journal.head();
      await assert.rejects(revoke(), new RegExp('stop_' + point.replaceAll('-', '_')));
      const pending = (await rows('SELECT is_open,pending,watermark FROM v2.recovery_gate'))[0];
      assert.equal(pending?.is_open, false);
      const commandId = (await decisions(label))[0]?.command_id;
      assert.equal(typeof commandId, 'string');
      assert.equal(await journal.head().then(head => head.sequence), before.sequence + Number(point !== 'before-append'));
      assert.equal((await rows('SELECT 1 FROM v2.denials WHERE command_id=$1', [commandId])).length, Number(point === 'before-reopen'));
      assert.equal(Number(pending?.watermark), before.sequence + Number(point === 'before-reopen'));
      if (point === 'before-append') await deactivate(grantor, false);

      fault = undefined;
      await revoke();
      await revoke(); // Applied: authorization stays unnecessary, even after membership was lost.
      const { head, entries } = await journal.read();
      assert.equal(entries.filter(entry => entry.denial.commandId === commandId).length, 1);
      assert.equal(head.sequence, before.sequence + 1);
      assert.deepEqual(await rows('SELECT is_open,pending,watermark,head FROM v2.recovery_gate'),
        [{ is_open: true, pending: null, watermark: String(head.sequence), head: head.hash }]);
      assert.equal((await rows('SELECT 1 FROM v2.denials WHERE command_id=$1', [commandId])).length, 1);
      assert.deepEqual((await decisions(label)).map(row => [row.outcome, row.grant_id]), [['allow', grant.grantId]]);
      await denied(label + '-after', 'grant_invalid_or_expired', readThrough(label + '-after', grant));
    }

    await member('s3-stale-grantor', gogo, 'employee');
    await member('s3-unrelated', gogo, 'employee');
    const grantor = await principals.resolve('s3-stale-grantor', gogo);
    const unrelated = await principals.resolve('s3-unrelated', gogo);
    const grant = direct('s3-other-grant', grantor, owner);
    await provision(db, sql => storeGrant(sql, grant, grantor));
    const request = { grant: ref(grant), resource: brain };
    const before = await journal.head();
    await denied('s3-unrelated', 'revoke_not_authorized', admin.revoke(unrelated, request, 's3-unrelated'));
    const rawAuthorize = (label: string) => withConnection(recoveryPool, client => transaction(client, async sql => {
      const { actorId, principalId } = unrelated.principal.subject;
      await sql.query('SELECT v2.authorize_revocation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)', [
        scopeKey(gogo), grant.grantId, grant.revision, grant.revokeEpoch, actorId, principalId, unrelated.scopeEpoch,
        principals.policyDigest, principals.environmentId, unrelated.channel, unrelated.sessionId,
        { decisionId: sha256(label), requestDigest: sha256(label + ':request'), targetDigest: sha256(label + ':target'),
          commandId: label, correlationId: label },
      ]);
      await sql.query('UPDATE v2.recovery_gate SET is_open=false,pending=$1 WHERE singleton',
        [{ commandId: label, scope: gogo, kind: 'revoke_grant', targetId: grant.grantId }]);
    }));
    const proveDefinerRefused = (label: string) => assert.rejects(rawAuthorize(label), /revoke_not_authorized/);
    await proveDefinerRefused('s3-d33-check');
    const authorizeSignature = 'v2.authorize_revocation(text,text,bigint,bigint,text,text,bigint,text,text,text,text,jsonb)';
    try {
      await sqlMutant(db, authorizeSignature, source =>
        source.replace(/IF v2\.revoke_authorized\([\s\S]*?\) IS NOT TRUE THEN/, 'IF false THEN'), async () => {
        await assert.rejects(proveDefinerRefused('s3-d33-mutant'), assert.AssertionError);
        assert.equal((await decisions('s3-d33-mutant'))[0]?.outcome, 'allow');
      });
    } finally {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true,pending=NULL WHERE singleton'));
    }
    assert.equal(await readThrough('s3-before-loss', grant), 1);
    await deactivate(grantor, false);
    await denied('s3-stale-grantor', 'invalid_or_stale_scope', admin.revoke(grantor, request, 's3-stale-grantor'));
    assert.deepEqual(await journal.head(), before);
    assert.equal((await rows('SELECT is_open FROM v2.recovery_gate'))[0]?.is_open, true);
    await admin.revoke(owner, request, 's3-owner-revokes-anothers-grant');
    assert.equal((await decisions('s3-owner-revokes-anothers-grant'))[0]?.outcome, 'allow');

    const label = 's3-missing-pending-proof';
    const commandId = canonicalDigest({ scope: gogo, grant: request.grant, requester: owner.principal.subject, correlationId: label });
    const pending: Denial = { commandId, scope: gogo, kind: 'revoke_grant', targetId: grant.grantId };
    const seedPending = (value: Denial) => withConnection(db, sql =>
      sql.query('UPDATE v2.recovery_gate SET is_open=false,pending=$1 WHERE singleton', [value]));
    await seedPending(pending);
    try {
      await assert.rejects(admin.revoke(owner, request, label), /recovery_required/);
      await seedPending({ ...pending, targetId: 'different-target' });
      await assert.rejects(admin.revoke(owner, request, label), /denial_command_conflict/);
      assert.deepEqual(await decisions(label), []);
      assert.equal((await journal.read()).entries.some(entry => entry.denial.commandId === commandId), false);
    } finally {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true,pending=NULL WHERE singleton'));
    }
  });
}
