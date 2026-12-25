import { brokerOwner } from '../fixtures/broker-owner.ts';
import { fixtureBroker, fixtureDeployment, fixturePolicyDigest } from '../integration/pg-fixture.ts';
import { LegacyCommandsFixture as Commands, LegacyBrainQueriesFixture as BrainQueries } from '../fixtures/legacy-ingress.ts';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import pg from 'pg';
import { migrate, migrations, recovery014Migrations, recovery033Migrations, postgresPool, scopeKey,
  withConnection } from '../../src/persistence/postgres.ts';
import type { Connection, ConnectionPool } from '../../src/persistence/postgres.ts';
import { FileDenialJournal, genesis, Recovery, registryDenial } from '../../src/persistence/journal.ts';
import type { Denial } from '../../src/persistence/journal.ts';
import { PolicyAdmin, PrincipalBroker } from '../../src/persistence/policy.ts';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { currentOrder, lockGoal, workflowBlockRecorded, workflowKey } from '../../src/persistence/commands.ts';
import { callerGrantReissueBytes, NewCallerGrantReissueClaimsSchema } from '../../src/contracts/caller-grant-reissue.ts';
import { reissueCallerGrants } from '../../src/persistence/caller-grant-reissue.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { gogo, personal, planAuthority, ownerGrant, grantRef } from '../contracts/fixtures.ts';
import { independentCritique } from '../fixtures/critique.ts';

void test('#545 transition rejects expired same-deployment successors without a prior receipt', async () => {
  const plan = { ...planAuthority().plan, revision: 2 };
  const { path, requestedBy: owner } = plan;
  const { environmentId } = fixtureDeployment;
  const key = workflowKey(environmentId, path);
  const fromPolicyDigest = canonicalDigest('policy-a');
  const expiredAt = '2026-01-02T00:00:00Z';
  const committedAt = new Date('2026-01-03T00:00:00Z');
  const claims = NewCallerGrantReissueClaimsSchema.parse({
    version: 1, action: 'reissue-caller-grants', environmentId, policyDigest: fixturePolicyDigest,
    transitionReceiptId: canonicalDigest('a-to-b'), owner, ownerEpoch: plan.scopeEpoch, path,
    runId: 'fixture-run', logicalRunId: opaqueWorkflowId(key), workflowLineage: '00000000-0000-4000-8000-000000000001',
    expectedGeneration: 1, planDigest: planDigest(plan), approvalId: 'approval-1', nonce: 'caller-reissue',
    issuedAt: committedAt.toISOString(), expiresAt: '2026-01-03T00:05:00Z',
    predecessors: {
      'goal.create': grantRef('successor-create'), 'goal.control.owner': grantRef('successor-control'),
      'goal.read': grantRef('successor-read'),
    },
  });
  const approval = {
    version: 1, canonicalizationVersion: 1, path, approvalId: claims.approvalId, commandId: 'approve-1',
    decidedAt: expiredAt, owner, decision: 'approve', planDigest: claims.planDigest, planRevision: plan.revision,
    scopeEpoch: plan.scopeEpoch, effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
    taskId: null, authorization: grantRef(ownerGrant.grantId),
  };
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const signature = sign(null, callerGrantReissueBytes(claims), privateKey).toString('base64url');
  const statements: string[] = [];
  const connection: Connection = {
    query(sql, parameters) {
      statements.push(sql);
      const rows = (() => {
        if (sql.includes('lock_deployment_transition_gate')) return [{ is_open: true, proof: true, watermark: genesis.sequence, head: genesis.hash }];
        if (sql.includes('g5_owner_key_pin')) return [{ spki, spki_digest: sha256(spki) }];
        if (sql.includes('FROM v2.deployment WHERE')) return [{ environment_id: environmentId, policy_digest: fixturePolicyDigest }];
        if (sql.includes('FROM v2.deployment_transition_receipts')) return [{ receipt_id: 'transitionReceiptId' in claims && claims.transitionReceiptId,
          from_policy_digest: fromPolicyDigest, to_policy_digest: fixturePolicyDigest, committed_at: committedAt }];
        if (sql.includes('FROM v2.memberships')) return [{ planning: true }];
        if (sql.includes('FROM v2.goals g JOIN v2.goal_heads')) return [{
          body: { version: 1, path: { scope: path.scope, goalId: path.goalId }, environmentId, owner, phase: 'intake',
            workflowSequence: 0, projectionLag: 0, objective: 'Fixture', createdAt: expiredAt },
          workflow_key: key, workflow_lineage: claims.workflowLineage, recovery_generation: claims.expectedGeneration,
          scope_epoch: plan.scopeEpoch, plan_id: path.planId, workflow_phase: 'executing', admission_open: true,
          sequence: 2, workflow_sequence: 2,
        }];
        if (sql.includes('FROM v2.plan_versions')) return [{ body: plan, digest: claims.planDigest, canonical_bytes: planBytes(plan) }];
        if (sql.includes('FROM v2.approvals')) return [{ body: approval }];
        if (sql.includes("jsonb_each(r.body->'successors')")) {
          assert.deepEqual(parameters, [environmentId, scopeKey(path.scope), Object.values(claims.predecessors).map(ref => ref.grantId)]);
          return [{ exists: 1 }];
        }
        assert.doesNotMatch(sql, /FROM v2\.grants|INSERT INTO/u, 'successor origin must be checked before reading or writing grants');
        return [];
      })();
      return Promise.resolve({ rows, rowCount: rows.length });
    },
    release() {},
  };
  const pool: ConnectionPool = { connect: () => Promise.resolve(connection), end: () => Promise.resolve() };
  await assert.rejects(reissueCallerGrants(pool, {
    context: brokerOwner, externalId: 'owner', policyVersion: ownerGrant.policyVersion, journalHead: () => Promise.resolve(genesis),
  }, { claims, signature }), { message: 'caller_reissue_prior_receipt' });
  assert.equal(statements.at(-1), 'ROLLBACK');
  assert.ok(statements.every(sql => !sql.startsWith('INSERT')));
});

void test('G3 migrations follow the launcher and Goal recovery migrations', async () => {
  const expected = [
    '0012_launcher_failure.sql', '0013_workflow_retry.sql', '0014_exhausted_reasoning_claim.sql', '0015_goal_recovery.sql',
    '0016_candidate_bytes.sql', '0017_plan_critique.sql', '0018_planning_benchmark.sql', '0019_owner_review.sql',
    '0020_replan.sql', '0021_owner_review_repair.sql', '0022_critique_authority.sql', '0023_verified_reviews.sql',
  ];
  const registered = migrations.slice(migrations.indexOf('0011_reasoning_recovery.sql') + 1);
  assert.deepEqual(registered.slice(0, expected.length), expected);
  for (const name of expected) {
    assert.ok((await readFile(new URL(`../../migrations/${name}`, import.meta.url), 'utf8')).trim());
  }
});

// PostgreSQL resolves a bare name to a column of an enclosing query before it considers a
// set-returning function's alias. 0068 joins plan actions inside queries over v2.grants, whose
// rows carry action, purpose and capability columns, so every element column has its own name.
void test('#379 renewal SQL names each expanded JSON element instead of relying on a table alias', async () => {
  const sql = await readFile(new URL('../../migrations/0068_run_renewal.sql', import.meta.url), 'utf8');
  const expansions = [...sql.matchAll(/jsonb_array_elements\(([^()]*)\)([^\n,]*)/gu)];
  assert.equal(expansions.length, 6);
  const grantColumns = new Set(['action', 'purpose', 'capability', 'task', 'body', 'resource_kind', 'resource_id', 'grant_id']);
  for (const [text, , alias] of expansions) {
    const named = /^ AS (\w+)\((\w+)\)/u.exec(alias ?? '');
    assert.ok(named, text);
    assert.equal(grantColumns.has(named[1]!) || grantColumns.has(named[2]!), false, text);
    assert.match(sql, new RegExp('\\b' + named[2] + '(?:->|#>>)', 'u'), text);
  }
  assert.doesNotMatch(sql, /(?<![\w.])(?:action|task)(?:->|#>>)/u);
  // A column also wins over a function parameter, so no query may name an output after one.
  const parameters = new Set([...sql.matchAll(/CREATE(?: OR REPLACE)? FUNCTION v2\.\w+\(([^)]*)\)/gu)]
    .flatMap(([, list]) => (list ?? '').split(',').map(item => item.trim().split(/\s+/u)[0] ?? '')).filter(Boolean));
  assert.ok(parameters.has('approval') && parameters.has('action'));
  for (const [, name] of sql.matchAll(/\bAS (\w+)(?=[,\s)])(?!\s*\$\$)/gu)) assert.equal(parameters.has(name!), false, name);
});

void test('#379 renewal edges force RLS, stay inside the selected scope and are closed to v2_app', async () => {
  const sql = await readFile(new URL('../../migrations/0068_run_renewal.sql', import.meta.url), 'utf8');
  const statements = sql.split(';').map(statement => statement.trim().replace(/\s+/g, ' '));
  for (const mode of ['ENABLE', 'FORCE']) assert.ok(statements.includes(`ALTER TABLE v2.run_renewals ${mode} ROW LEVEL SECURITY`), mode);
  const policies = statements.filter(statement => /^CREATE POLICY \w+ ON v2\.run_renewals /.test(statement));
  assert.equal(policies.length, 2);
  assert.ok(policies.includes('CREATE POLICY renewal_read ON v2.run_renewals FOR SELECT TO v2_policy USING (scope_id=v2.selected_scope())'));
  assert.ok(policies.some(policy => policy.startsWith("CREATE POLICY renewal_write ON v2.run_renewals FOR INSERT TO v2_owner WITH CHECK (session_user='g5_control' AND v2.owned(scope_id,'command')")));
  assert.deepEqual(statements.filter(statement => /^GRANT .* ON v2\.run_renewals /.test(statement)), ['GRANT SELECT ON v2.run_renewals TO v2_policy']);
});

void test('#290 stop authority forces RLS and scopes key access by environment', async () => {
  const sql = await readFile(new URL('../../migrations/0057_scheduler_claim_lifecycle.sql', import.meta.url), 'utf8');
  const statements = sql.split(';').map(statement => statement.trim().replace(/\s+/g, ' '));
  for (const mode of ['ENABLE', 'FORCE']) {
    assert.ok(statements.includes(`ALTER TABLE v2.g5_stop_authority ${mode} ROW LEVEL SECURITY`), mode);
  }
  const policies = statements.filter(statement => /^CREATE POLICY \w+ ON v2\.g5_stop_authority /.test(statement));
  assert.equal(policies.length, 2);
  assert.ok(policies.some(policy => policy.endsWith("FOR SELECT TO v2_owner USING (environment_id = v2.setting('environment'))")));
  assert.ok(policies.some(policy => policy.endsWith('FOR INSERT TO v2_provision WITH CHECK ( environment_id = (SELECT d.environment_id FROM v2.deployment d WHERE d.singleton) )')));
});

void test('V2-014 preserves the S2 recovery cut when registering S3', async () => {
  assert.deepEqual(migrations.slice(migrations.indexOf('0026_policy.sql'), migrations.indexOf('0100_telegram_intake_goal.sql') + 1), ['0026_policy.sql', '0028_policy_facts.sql', '0029_command_policy.sql',
    '0030_notice_openrouter.sql', '0031_brain_turn_records.sql', '0032_brain_snapshots.sql',
    '0033_brain_provider_bindings.sql', '0034_brain_registry_recovery.sql', '0035_brain_credential_issuance.sql',
    '0036_brain_consume_peer_binding.sql', '0037_brain_claim_peer_binding.sql', '0038_goal_evidence_bindings.sql',
    '0039_company_goal_evidence.sql', '0040_v1_import_history.sql', '0041_v1_import_history_write.sql',
    '0042_v1_import_receipt_guard.sql', '0043_v1_import_write_guard.sql', '0044_g5_execution_recovery.sql',
    '0045_scheduler_claims.sql', '0046_company_finance_totals.sql', '0047_handoff_reassignment.sql',
    '0048_skill_versions.sql', '0049_g5_owner_key_pin.sql', '0050_g5_owner_key_pin_rls.sql', '0051_g5_owner_approval.sql',
    '0052_telegram_open_recovery.sql', '0053_telegram_binding.sql', '0054_g5_worker_key_pin.sql', '0055_g5_attempt_cancellation.sql', '0056_scheduler_claim_expiry.sql', '0057_scheduler_claim_lifecycle.sql', '0058_scheduler_claim_supersession.sql', '0059_scheduler_claim_completion.sql', '0060_g5_readback_authority.sql', '0061_pilot_planner_turns.sql', '0062_pilot_critic_turns.sql', '0063_g5_planning_window_readback.sql', '0064_request_identity.sql', '0065_run_checkpoints.sql', '0066_checkpoint_read_scope.sql', '0067_goal_authorization_wait.sql', '0068_run_renewal.sql', '0069_scheduler_claim_successions.sql', '0070_budget_window_continuity.sql',
    '0071_command_id_conflicts.sql', '0072_g5_logical_publish_effects.sql', '0073_pilot_reasoning_attempts.sql', '0074_pilot_critic_prestart_retry.sql', '0075_builder_usage_receipts.sql', '0076_builder_usage_record_link.sql',
    '0077_g5_dml_authority.sql', '0078_pilot_reasoning_generations.sql', '0079_g5_verification_receipts.sql', '0080_g5_publish_rebase.sql', '0081_g5_publish_verification.sql',
    '0082_g5_pilot_root_grants.sql', '0083_deployment_transition.sql', '0084_g5_verifier_authority.sql', '0085_preplan_goal_close.sql',
    '0086_preplan_close_grants.sql', '0087_caller_grant_reissue.sql', '0088_caller_grant_reissue_create.sql', '0089_role_routes.sql',
    '0090_goal_route_snapshot.sql', '0091_pilot_telegram_binding.sql', '0092_telegram_transition_checkpoint.sql', '0093_g5_owner_recovery.sql',
    '0094_g5_pre_publish_release.sql', '0095_g5_same_deployment_caller_reissue.sql', '0096_telegram_review_feedback.sql',
    '0097_telegram_catalog_read.sql', '0098_telegram_outbox.sql', '0099_telegram_intake_route.sql',
    '0100_telegram_intake_goal.sql']);
  assert.deepEqual(recovery014Migrations, [...migrations.slice(0, migrations.indexOf('0026_policy.sql') + 1), '0027_policy_recovery.sql']);
  const recovery = await readFile(new URL('../../migrations/0027_policy_recovery.sql', import.meta.url), 'utf8');
  assert.equal(recovery.trim().split(';').filter(Boolean).length, 1);
  assert.match(recovery, /^REVOKE EXECUTE ON FUNCTION[\s\S]*FROM PUBLIC, v2_policy, v2_app, v2_runtime_admin, v2_provision, v2_recovery;\s*$/);
});

void test('A3S10-F-05 recovery accepts only exact rehearsed prefixes and their completed histories', async t => {
  const rows = await Promise.all(migrations.map(async (name, index) => ({ ordinal: index + 1, name,
    digest: sha256(await readFile(new URL(`../../migrations/${name}`, import.meta.url), 'utf8')) })));
  for (const [name, length, approved] of [['S2', 25, true], ['S3', 26, true], ['0029', 27, false],
    ['0031', 29, false], ['0032', 30, false], ['incomplete', 24, false], ['bad digest', 26, false]] as const) {
    await t.test(name, async () => {
      const history: { ordinal: number; name: string; digest: string }[] = rows.slice(0, length);
      if (name === 'bad digest') history[2] = { ...rows[2]!, digest: '0'.repeat(64) };
      const writes: string[] = [];
      const pool: ConnectionPool = { end: () => Promise.resolve(), connect: () => Promise.resolve({
        release() {},
        query(statement, parameters = []) {
          if (statement.startsWith('INSERT INTO public.v2_migration_history')) {
            const [ordinal, name, digest] = parameters as [number, string, string];
            history.push({ ordinal, name, digest });
          } else if (!/^(BEGIN|COMMIT|ROLLBACK|SET LOCAL ROLE|SELECT |CREATE TABLE IF NOT EXISTS public.v2_migration_history)/.test(statement)) {
            writes.push(statement);
          }
          return Promise.resolve({ rows: statement.startsWith('SELECT ordinal') ? [...history] : [], rowCount: null });
        },
      }) };
      if (approved) {
        await migrate(pool, undefined, 'recovery/014');
        await migrate(pool, undefined, 'recovery/014');
        assert.equal(writes.length, 1);
        assert.match(writes[0]!, /^REVOKE EXECUTE/);
        assert.deepEqual(history.slice(length).map(row => [row.ordinal, row.name]), [[length + 1, '0027_policy_recovery.sql']]);
        await assert.rejects(migrate(pool), /unknown_migration_history/);
      } else {
        await assert.rejects(migrate(pool, undefined, 'recovery/014'),
          name === 'bad digest' ? /migration_history_mismatch/ : /recovery_014_unapproved_prefix/);
        assert.deepEqual(writes, []);
        assert.equal(history.length, length);
      }
    });
  }
});

void test('the pinned recovery cuts accept their histories and reject a changed migration', async () => {
  const rows = await Promise.all(migrations.map(async (name, index) => ({ ordinal: index + 1, name,
    digest: sha256(await readFile(new URL('../../migrations/' + name, import.meta.url))) })));
  let history = rows;
  let restores = 0;
  const pool: ConnectionPool = { end: () => Promise.resolve(), connect: () => Promise.resolve({
    release() {},
    query(statement) {
      if (statement === 'SELECT v2.begin_registry_restore()') restores++;
      return Promise.resolve({ rows: statement.startsWith('SELECT ordinal') ? history : [], rowCount: null });
    },
  }) };
  await assert.rejects(migrate(pool, undefined, 'recovery/074'), /recovery_074_unapproved_prefix/u);
  await assert.rejects(migrate(pool, undefined, 'recovery/080'), /recovery_080_unapproved_prefix/u);
  await assert.rejects(migrate(pool, undefined, 'recovery/081'), /recovery_081_unapproved_prefix/u);
  await assert.rejects(migrate(pool, undefined, 'recovery/082'), /recovery_082_unapproved_prefix/u);
  await assert.rejects(migrate(pool, undefined, 'recovery/083'), /recovery_083_unapproved_prefix/u);
  await assert.rejects(migrate(pool, undefined, 'recovery/084'), /recovery_084_unapproved_prefix/u);
  await assert.rejects(migrate(pool, undefined, 'recovery/085'), /recovery_085_unapproved_prefix/u);
  await assert.rejects(migrate(pool, undefined, 'recovery/086'), /recovery_086_unapproved_prefix/u);
  await assert.rejects(migrate(pool, undefined, 'recovery/087'), /recovery_087_unapproved_prefix/u);
  assert.equal(restores, 0);
  for (const cut of ['103', '099', '098', '097', '096', '095', '094', '093', '092', '091', '090', '089', '088', '087', '086', '085', '084', '083', '082', '081', '080', '079', '078', '077', '076', '075', '074'] as const) {
    const boundary = rows.findIndex(row => row.name.startsWith(`${cut.padStart(4, '0')}_`));
    assert.ok(boundary >= 0, `Missing migration for recovery/${cut}`);
    history = rows.slice(0, boundary + 1).map(row => ({ ...row }));
    const restoresBefore: number = restores;
    const mismatch = new RegExp(`recovery_${cut}_manifest_mismatch`, 'u');
    if (cut >= '080') {
      const generation = history.find(row => row.name === '0078_pilot_reasoning_generations.sql')!;
      const generationDigest = generation.digest;
      generation.digest = '0'.repeat(64);
      await assert.rejects(migrate(pool, undefined, `recovery/${cut}`), mismatch);
      assert.equal(restores, restoresBefore);
      generation.digest = generationDigest;
    }
    const expectedRestores: number = restoresBefore + 1;
    await migrate(pool, undefined, `recovery/${cut}`);
    assert.equal(restores, expectedRestores);
    history.at(-1)!.digest = '0'.repeat(64);
    await assert.rejects(migrate(pool, undefined, `recovery/${cut}`), mismatch);
    assert.equal(restores, expectedRestores);
  }
});

void test('A-06 recovery/033 accepts only the pinned 0033/0034 ledgers before writing', async t => {
  assert.deepEqual(recovery033Migrations, migrations.slice(0, 32));
  const approved = await Promise.all(recovery033Migrations.map(async (name, index) => ({ ordinal: index + 1, name,
    digest: sha256(await readFile(new URL(`../../migrations/${name}`, import.meta.url), 'utf8')) })));
  const cases = [
    ['0033', approved.slice(0, -1), true],
    ['0034', approved, true],
    ['0035', [...approved, { ordinal: 33, name: '0035_brain_credential_issuance.sql', digest: '0'.repeat(64) }], false],
    ['0032', approved.slice(0, -2), false],
    ['truncated', approved.slice(0, 12), false],
    ['extra', [...approved, { ordinal: approved.length + 1, name: '9999_extra.sql', digest: '0'.repeat(64) }], false],
    ['reordered', approved.slice(0, -1).map((row, index, rows) => index === rows.length - 2 ? rows.at(-1)! :
      index === rows.length - 1 ? rows.at(-2)! : row), false],
    ['bad digest', approved.slice(0, -1).map((row, index) => index === 4 ? { ...row, digest: '0'.repeat(64) } : row), false],
    ['0027', approved.slice(0, -1).map((row, index) => index === 4 ? { ...row, name: '0027_policy_recovery.sql' } : row), false],
  ] as const;
  for (const [label, initial, accepted] of cases) await t.test(label, async () => {
    const history: { ordinal: number; name: string; digest: string }[] = initial.map(row => ({ ...row }));
    const writes: string[] = [];
    const pool: ConnectionPool = { end: () => Promise.resolve(), connect: () => Promise.resolve({
      release() {},
      query(statement, parameters = []) {
        if (statement.startsWith('SELECT ordinal')) return Promise.resolve({ rows: [...history], rowCount: history.length });
        if (statement.startsWith('INSERT INTO public.v2_migration_history')) {
          const [ordinal, name, digest] = parameters as [number, string, string];
          history.push({ ordinal, name, digest });
        } else if (statement.startsWith('SELECT v2.begin_registry_restore()')
          || !/^(BEGIN|COMMIT|ROLLBACK|SET LOCAL ROLE|SELECT |CREATE TABLE IF NOT EXISTS)/.test(statement)) {
          writes.push(statement);
        }
        return Promise.resolve({ rows: [], rowCount: null });
      },
    }) };
    if (accepted) {
      await migrate(pool, undefined, 'recovery/033');
      assert.equal(history.length, recovery033Migrations.length);
      assert.equal(history.at(-1)?.name, '0034_brain_registry_recovery.sql');
      assert.equal(writes.length, initial.length === recovery033Migrations.length ? 1 : 2);
      if (initial.length !== recovery033Migrations.length) assert.match(writes[0]!, /^-- A-06:/);
      // The restore boundary also takes a new registry incarnation (stale snapshot tickets).
      assert.match(writes.at(-1)!, /^SELECT v2\.begin_registry_restore\(\)$/);
    } else {
      await assert.rejects(migrate(pool, undefined, 'recovery/033'),
        label === '0027' ? /unknown_migration_history/ :
          label === '0035' || label === '0032' || label === 'truncated' || label === 'extra'
            ? /recovery_033_unapproved_prefix/ : /recovery_033_manifest_mismatch/);
      assert.deepEqual(writes, []);
      assert.deepEqual(history, initial);
    }
  });
});

void test('0009 keeps the migration role and brackets the policy function ownership transfers', async () => {
  const sql = await readFile(new URL('../../migrations/0009_context.sql', import.meta.url), 'utf8');
  assert.doesNotMatch(sql, /\b(?:SET\s+(?:(?:LOCAL|SESSION)\s+)?|RESET\s+)(?:ROLE|SESSION\s+AUTHORIZATION)\b/i);
  assert.deepEqual(sql.match(/^(?:(?:GRANT|REVOKE) CREATE ON SCHEMA|ALTER FUNCTION)\b.*;$/gm), [
    'GRANT CREATE ON SCHEMA v2 TO v2_policy;',
    'ALTER FUNCTION v2.evidence_grant(text,text,bigint,bigint,text,text) OWNER TO v2_policy;',
    'ALTER FUNCTION v2.context_source_digest(text,text,text,bigint,text) OWNER TO v2_policy;',
    'REVOKE CREATE ON SCHEMA v2 FROM v2_policy;',
  ]);
});

void test('E-06 a checked-out driver error rejects work and discards that client', async t => {
  const release = t.mock.fn<(destroy?: boolean) => void>();
  const client = Object.assign(new pg.Client(), { release });
  const replacement = Object.assign(new pg.Client(), { release: t.mock.fn() });
  const connect = t.mock.method(pg.Pool.prototype, 'connect', () => Promise.resolve(client));
  connect.mock.mockImplementationOnce(() => Promise.resolve(replacement), 1);
  const pool = postgresPool('fixture', 1);
  t.after(() => pool.end());
  let enter!: () => void;
  let resume!: () => void;
  const entered = new Promise<void>(resolve => { enter = resolve; });
  const paused = new Promise<void>(resolve => { resume = resolve; });
  const operation = withConnection(pool, async () => {
    enter();
    await paused;
  });
  const failure = new Error('server terminated checked-out connection');
  try {
    await entered;
    assert.doesNotThrow(() => client.emit('error', failure), 'unchecked client error would crash the process');
    await assert.rejects(operation, failure);
    assert.deepEqual(release.mock.calls.map(call => call.arguments), [[true]]);
    assert.equal(await withConnection(pool, () => Promise.resolve(42)), 42);
    assert.equal(replacement.release.mock.callCount(), 1);
  } finally {
    resume();
    await Promise.allSettled([operation]);
  }
});

function instrumentPool(ready = true) {
  const calls: { statement: string; parameters: unknown[] }[] = [];
  const releases: (boolean | undefined)[] = [];
  const connection: Connection = {
    query(statement, parameters = []) {
      calls.push({ statement, parameters });
      return Promise.resolve({ rows: [{ ready }], rowCount: 1 });
    },
    release(destroy) { releases.push(destroy); },
  };
  const pool: ConnectionPool = { connect() { return Promise.resolve(connection); }, end() { return Promise.resolve(); } };
  return { calls, releases, pool };
}

for (const cause of ['deadline', 'disconnect'] as const) {
  void test(`E-10 ${cause} aborts a paused export before the next write`, async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const log = t.mock.method(console, 'error', () => {});
    const digest = 'a'.repeat(64);
    const source = { version: 1, scope: gogo, brainId: 'brain', sourceId: 'source', sourceRevision: 'rev',
      aclRevision: 1, collectorPrincipalId: 'collector', digest, observedAt: '2026-01-01T00:00:00Z' };
    const rows = ['first', 'second'].map(documentId => ({ body: { version: 1, scope: gogo, brainId: 'brain',
      documentId, source, digest, classification: 'private', freshUntil: '2999-01-01T00:00:00Z' } }));
    const { pool } = instrumentPool();
    const client = await pool.connect();
    let disconnect!: (error: Error) => void;
    client.failure = new Promise<never>((_resolve, reject) => { disconnect = reject; });
    const query = client.query.bind(client);
    client.query = (statement, parameters) => statement.startsWith('SELECT body FROM v2.documents')
      ? Promise.resolve({ rows, rowCount: rows.length }) : query(statement, parameters);
    const api = new BrainQueries(fixtureBroker(pool, { head: () => Promise.resolve(genesis) }));
    let enter!: () => void;
    let resume!: () => void;
    const entered = new Promise<void>(resolve => { enter = resolve; });
    const paused = new Promise<void>(resolve => { resume = resolve; });
    const emitted: string[] = [];
    let callbacks = 0;
    let observedAbort = false;
    const result = api.export(brokerOwner, 'review', gogo, 'brain', () => Promise.resolve(true),
      async (document, signal) => {
        callbacks++;
        enter();
        await paused;
        observedAbort = signal?.aborted === true;
        signal?.throwIfAborted();
        emitted.push(document.documentId);
      });
    const outcome = Promise.allSettled([result]);
    let settled = false;
    void outcome.then(() => { settled = true; });
    try {
      await entered;
      if (cause === 'deadline') t.mock.timers.tick(5_000);
      else {
        disconnect(new Error('disconnected'));
        resume();
      }
      await new Promise<void>(resolve => setImmediate(resolve));
      assert.ok(settled, 'export must fail while the writer is still paused');
    } finally {
      resume();
      await outcome;
      await new Promise<void>(resolve => setImmediate(resolve));
    }
    await assert.rejects(result, cause === 'deadline' ? /export_emit_timeout/ : /disconnected/);
    assert.equal(observedAbort, true);
    assert.equal(callbacks, 1);
    assert.deepEqual(emitted, []);
    assert.ok(log.mock.calls.some(call => call.arguments[0] === JSON.stringify({
      event: 'brain_export', status: 'failed', brainId: 'brain',
    })));
  });
}

void test('BrokerUsesOnlyVerifiedBindingsAndTransactionLocalSettings', async () => {
  const { calls, releases, pool } = instrumentPool();
  const broker = fixtureBroker(pool, { head() { return Promise.resolve(genesis); } });
  const owner = brokerOwner;
  await assert.rejects(broker.run({ ...owner }, { purpose: 'review', action: 'read' }, () => assert.fail('forged context reached SQL')), /invalid_or_stale_scope/);
  assert.equal(calls.length, 0);
  assert.equal(await broker.run(owner, { purpose: 'review', action: 'export' }, () => Promise.resolve(17)), 17);
  assert.equal(calls[0]?.statement, 'BEGIN');
  assert.deepEqual(calls[1]?.parameters, ['0', genesis.hash]);
  assert.equal(calls[2]?.statement.match(/set_config\([^)]*, true\)/g)?.length, 17);
  assert.match(calls[2]?.statement ?? '', /set_config\('v2\.external_digest', \$17, true\)/);
  assert.deepEqual(calls[2]?.parameters.slice(0, 8),
    [owner.principal.subject.actorId, owner.principal.subject.principalId, 'organization',
      gogo.organizationId, gogo.workspaceId, gogo.productId, 'review', 'export']);
  assert.deepEqual(calls[2]?.parameters.slice(13),
    [fixtureDeployment.environmentId, fixturePolicyDigest, owner.channel, sha256('owner')]);
  assert.equal(calls[3]?.statement, 'COMMIT');
  const order = { lineage: '5fc65669-dc09-4abe-9c62-e4f39bf9f599', sequence: 5, token: genesis.hash };
  await broker.run(owner, { purpose: 'command', action: 'read', order }, () => Promise.resolve());
  assert.match(calls[7]?.statement ?? '', /v2.order_lineage.*v2.order_sequence[\s\S]*v2.order_token/);
  assert.deepEqual(calls[7]?.parameters, [order.lineage, '5', order.token]);
  assert.equal(calls[8]?.statement, 'COMMIT');
  assert.deepEqual(releases, [false, false]);
  assert.notEqual(scopeKey(gogo), scopeKey(personal));
});

void test('BrokerFailsClosedOnWatermarkMismatchMissingAuthorityAndAbortedWork', async () => {
  const { calls, releases, pool } = instrumentPool(false);
  const deny = fixtureBroker(pool, { head() { return Promise.resolve(genesis); } });
  const owner = brokerOwner;
  const request = { purpose: 'review', action: 'read' } as const;
  await assert.rejects(deny.run(owner, request, () => assert.fail('closed gate')), /denial_authority_unavailable/);
  assert.deepEqual(calls.map(call => call.statement), ['BEGIN', 'SELECT v2.lock_open_gate($1, $2) AS ready', 'ROLLBACK']);
  assert.deepEqual(releases, [true]);

  const open = instrumentPool();
  await assert.rejects(fixtureBroker(open.pool, { head() { throw new Error('witness_lost'); } })
    .run(owner, request, () => assert.fail('lost authority')), /witness_lost/);
  assert.deepEqual(open.calls.map(call => call.statement), ['BEGIN', 'ROLLBACK']);
  await assert.rejects(fixtureBroker(open.pool, { head() { return Promise.resolve(genesis); } }).run(owner, request, () => Promise.reject(new Error('abort'))), /abort/);
  assert.equal(open.calls.at(-1)?.statement, 'ROLLBACK');
  assert.deepEqual(open.releases, [true, true]);
  assert.throws(() => postgresPool('unused', 17), /invalid_pool_cap/);
});

void test('JournalIdempotencyIntegrityAndInterruptedWitness', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'journal-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const custody = join(directory, 'witness');
  await mkdir(custody);
  const witness = join(custody, 'head');
  const log = join(directory, 'denials.jsonl');
  const key = Buffer.alloc(32, 9);
  const journal = new FileDenialJournal(directory, witness, key);
  await journal.initialize();
  assert.deepEqual(await journal.head(), genesis);
  const oldWitness = await readFile(witness);
  const deny: Denial = { kind: 'revoke_grant', scope: gogo, commandId: 'revoke-1', targetId: 'example-grant' };
  const one = await journal.append(deny);
  assert.deepEqual(await journal.append(deny), one);
  await assert.rejects(journal.append({ ...deny, targetId: 'another' }), /denial_command_conflict/);
  const reopened = new FileDenialJournal(directory, witness, key);
  assert.deepEqual(await reopened.head(), { sequence: 1, hash: one.hash });

  await writeFile(witness, oldWitness);
  await assert.rejects(reopened.head(), /journal_unwitnessed_tail/);
  await assert.rejects(reopened.append({ ...deny, commandId: 'different' }), /journal_unwitnessed_tail/);
  assert.deepEqual(await reopened.append(deny), one);
  const two = await reopened.append({ kind: 'tombstone_document', scope: gogo, brainId: 'brain', targetId: 'doc', commandId: 'deny-doc' });
  assert.equal(two.sequence, 2);
  assert.equal(two.previous, one.hash);
  const contents = await readFile(log, 'utf8');
  await writeFile(log, contents.replace('example-grant', 'changed'));
  await assert.rejects(reopened.head(), /journal_integrity_error/);
  await writeFile(log, contents.split('\n')[0] + '\n');
  await assert.rejects(reopened.head(), /journal_witness_mismatch/);
  await writeFile(log, contents.slice(0, -1));
  await assert.rejects(reopened.head(), /journal_truncated/);
});

void test('S-08 restore verifies the exact torn slot before changing the witness', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'registry-slot-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const witness = join(directory, 'witness');
  const journal = new FileDenialJournal(directory, witness, Buffer.alloc(32, 1));
  await journal.initialize();
  const before = await readFile(witness);
  const denial: Denial = { kind: 'revoke_grant', scope: gogo, targetId: 'grant', commandId: 'pending' };
  const entry = await journal.append(denial);
  const projected = { sequence: entry.sequence, hash: entry.hash };
  await writeFile(witness, before);
  // A DB that already claims the torn entry is not at its witnessed predecessor.
  await assert.rejects(journal.append(denial, projected), /recovery_required/);
  assert.deepEqual(await readFile(witness), before);
  assert.deepEqual(await journal.append(denial, genesis), entry);
  assert.deepEqual(await journal.head(), projected);
});

void test('I-DLG-3 policy mutation waits for recovery before reading the journal head', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'policy-journal-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const witness = join(directory, 'witness');
  const journal = new FileDenialJournal(directory, witness, Buffer.alloc(32, 2));
  await journal.initialize();
  const previousWitness = await readFile(witness);
  const denial: Denial = { kind: 'revoke_grant', scope: gogo, targetId: 'grant', commandId: 'revoke-while-waiting' };
  const entry = await journal.append(denial);
  await writeFile(witness, previousWitness);
  await assert.rejects(journal.head(), /journal_unwitnessed_tail/);

  const observedFence = new Error('fixture observed policy mutation fence');
  const connection: Connection = {
    async query(statement, parameters) {
      if (statement === 'SELECT pg_advisory_xact_lock_shared(171, 2)') {
        // Model the revoker finishing its pending append before releasing the exclusive lock.
        await journal.append(denial, genesis);
      }
      if (statement.startsWith('SELECT v2.policy_mutation_fence')) {
        assert.deepEqual(parameters, [entry.sequence, entry.hash]);
        throw observedFence;
      }
      return { rows: [], rowCount: null };
    },
    release() {},
  };
  const pool: ConnectionPool = { connect: () => Promise.resolve(connection), end: () => Promise.resolve() };
  const principals = new PrincipalBroker(pool, journal, fixtureDeployment, () => assert.fail('unexpected identity resolution'));
  const admin = new PolicyAdmin(principals, pool, new Recovery(pool, journal));
  await assert.rejects(admin.bindIdentity(brokerOwner, {
    version: 1, channel: 'cli', externalDigest: sha256('policy-wait'), ...brokerOwner.principal.subject,
    scope: brokerOwner.principal.scope, epoch: brokerOwner.scopeEpoch, active: true, namedBy: null,
  }, 'policy-wait'), error => error === observedFence);
});

// F-01: a registry pending is opened only by the writer authorizer on the caller's own login (receipt + pending in
// one transaction). Recovery refuses to open one or to return a durable result for one, callback or not; the
// retry's reauthorization happens in that authorizer (PG suite: brain-registry-recovery.ts).
void test('A-06 Recovery never opens or short-circuits a registry denial, with or without an authorizer', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'registry-retry-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const journal = new FileDenialJournal(directory, join(directory, 'witness'), Buffer.alloc(32, 6));
  await journal.initialize();
  const denial = registryDenial({ kind: 'revoke_brain_route_generation', scope: gogo,
    environmentId: 'dev-fixture', callerScopeId: scopeKey(gogo), brainScopeId: scopeKey(gogo), brainId: 'brain',
    generation: 1, expectedStatus: 'active', idempotencyKey: 'registry-retry',
    eventId: '00000000-0000-4000-8000-000000000006', requester: brokerOwner.principal.subject,
    correlationId: 'registry-retry', reason: 'grant_revoked' });
  await journal.append(denial);
  const head = await journal.head();
  const connection: Connection = {
    query(sql) {
      const rows = sql.startsWith('SELECT watermark')
        ? [{ watermark: head.sequence, head: head.hash, is_open: true, pending: null,
          restore_required: false, registry_incarnation: 1 }] : [];
      return Promise.resolve({ rows, rowCount: rows.length });
    },
    release() {},
  };
  const recovery = new Recovery({ connect: () => Promise.resolve(connection), end: () => Promise.resolve() }, journal);
  let calls = 0;
  await assert.rejects(recovery.apply(denial, () => { calls++; return Promise.resolve(); }), /registry_writer_required/);
  await assert.rejects(recovery.apply(denial), /registry_writer_required/);
  assert.equal(calls, 0, 'no caller-supplied callback can stand in for the writer authorizer');
  assert.deepEqual(await journal.head(), head, 'nothing appended');
});

void test('ArtifactEnvelopeBindsKeyScopeBrainAndEvidence', async () => {
  const plaintext = Buffer.from('synthetic artifact');
  const reference = { evidenceId: 'fixture-artifact', revision: 1, digest: sha256(plaintext) };
  const binding = { scope: gogo, brainId: 'fixture-brain', reference };
  const keys = new Map([['gogo-key', Buffer.alloc(32, 4)], ['gogo-key-copy', Buffer.alloc(32, 4)]]);
  const encryption = new ArtifactEncryption(id => Promise.resolve(keys.get(id)));
  const sealed = await encryption.seal('gogo-key', plaintext, binding);
  assert.deepEqual(await encryption.open('gogo-key', sealed, binding), plaintext);
  await assert.rejects(encryption.open('gogo-key-copy', sealed, binding));
  await assert.rejects(encryption.open('gogo-key', sealed, { ...binding, scope: personal }));
  await assert.rejects(encryption.open('gogo-key', sealed, { ...binding, reference: { ...reference, revision: 2 } }));
  keys.delete('gogo-key');
  await assert.rejects(encryption.open('gogo-key', sealed, binding), /artifact_key_unavailable/);
});

void test('F-03 retrying a pending denial cannot reopen an unreconciled restore', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'journal-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const journal = new FileDenialJournal(directory, join(directory, 'witness'), Buffer.alloc(32, 9));
  await journal.initialize();
  const pending: Denial = { kind: 'revoke_grant', scope: gogo, commandId: 'pending-denial', targetId: 'grant' };
  const state = { watermark: 0, head: genesis.hash, is_open: false, pending: pending as Denial | null, restore_required: false };
  const denials: Record<string, unknown>[] = [];
  const connection: Connection = {
    query(sql, parameters = []) {
      if (sql.includes('begin_registry_restore') || sql.includes('complete_registry_restore')) {
        return Promise.reject(new Error('0034_function_called_on_recovery_014_schema'));
      }
      if (sql.startsWith('SELECT watermark')) return Promise.resolve({ rows: [{ ...state }], rowCount: 1 });
      if (sql.startsWith('SELECT sequence')) return Promise.resolve({ rows: denials, rowCount: denials.length });
      if (sql.startsWith('INSERT INTO v2.denials')) {
        const [sequence, command_id, scope_id, kind, brain_id, target_id, entry_hash] = parameters;
        denials.push({ sequence, command_id, scope_id, kind, brain_id, target_id, entry_hash });
      }
      if (sql.includes('SET watermark=')) {
        state.watermark = Number(parameters[0]);
        state.head = String(parameters[1]);
      }
      if (sql.includes('restore_required=true')) state.restore_required = true;
      if (sql.includes('restore_required=false')) state.restore_required = false;
      if (sql.includes('is_open=true')) { state.is_open = true; state.pending = null; }
      return Promise.resolve({ rows: [], rowCount: 1 });
    },
    release() {},
  };
  const pool: ConnectionPool = { connect: () => Promise.resolve(connection), end: () => Promise.resolve() };
  const recovery = () => new Recovery(pool, journal);
  await assert.rejects(recovery().restoreLegacy(() => Promise.reject(new Error('artifact reconciliation failed'))), /artifact reconciliation failed/);
  await assert.rejects(recovery().apply(pending), /recovery_required/);
  assert.equal(state.is_open, false);
  await recovery().restoreLegacy(head => Promise.resolve(assert.equal(head.sequence, 1)));
  assert.equal(state.is_open, true);
  await recovery().apply(pending);
  assert.equal(denials.length, 1);
});

void test('F-05 admission rejects configuration and budget drift despite matching stored approval', async () => {
  const context = brokerOwner;
  const live = planAuthority();
  const path = { scope: gogo, goalId: live.plan.path.goalId };
  const approval = {
    version: 1, canonicalizationVersion: 1, path: live.plan.path, approvalId: 'approval-1', commandId: 'approve-1',
    decidedAt: '2026-01-02T00:00:00Z', owner: live.owner, decision: 'approve', planDigest: planDigest(live.plan),
    planRevision: live.plan.revision, scopeEpoch: live.scopeEpoch, effectiveConfigDigest: live.effectiveConfigDigest,
    grantSnapshotDigest: live.grantSnapshotDigest, taskId: null, authorization: grantRef(ownerGrant.grantId),
  };
  const connection: Connection = {
    query(sql) {
      let rows: Record<string, unknown>[] = [];
      if (sql.includes(' AS ready')) rows = [{ ready: true }];
      if (sql.includes('FROM v2.goal_heads')) rows = [{ revision: live.revision, sequence: live.revision,
        scope_epoch: live.scopeEpoch, plan_id: live.plan.path.planId, admission_open: false }];
      if (sql.includes('FROM v2.plan_versions')) rows = [{ plan: live.plan, digest: planDigest(live.plan),
        canonical_bytes: planBytes(live.plan), goal: {
        version: 1, path, environmentId: 'fixture', owner: live.owner, phase: 'intake',
        workflowSequence: 0, projectionLag: 0, objective: 'Fixture', createdAt: '2026-01-01T00:00:00Z',
      } }];
      if (sql.includes('WITH RECURSIVE history')) {
        rows = independentCritique(live.plan).map(body => ({ plan_digest: planDigest(live.plan), body }));
      }
      if (sql.includes('FROM v2.approvals')) rows = [{ body: approval }];
      if (sql.includes(' AS allowed')) rows = [{ allowed: true }];
      if (sql.includes('clock_timestamp')) rows = [{ now: new Date('2026-01-02T00:00:00Z') }];
      if (sql.includes(' AS fresh')) rows = [{ fresh: true }];
      return Promise.resolve({ rows, rowCount: 1 });
    },
    release() {},
  };
  const pool: ConnectionPool = { connect: () => Promise.resolve(connection), end: () => Promise.resolve() };
  for (const key of ['effectiveConfigDigest', 'budgetPolicyDigest'] as const) {
    const authority = {
      resolvePlanDigests: () => Promise.resolve({
        effectiveConfigDigest: live.effectiveConfigDigest, grantSnapshotDigest: live.grantSnapshotDigest,
        budgetPolicyDigest: live.budgetPolicyDigest, [key]: 'b'.repeat(64),
      }),
      resolveDecision() { return assert.fail('unexpected decision'); },
      resolveReplan() { return assert.fail('unexpected replan'); },
      authorizeAdmission: () => Promise.resolve(ownerGrant),
    };
    const commands = new Commands(fixtureBroker(pool, { head: () => Promise.resolve(genesis) }), authority);
    await assert.rejects(commands.execute(context, { path, expectedRevision: live.revision,
      commandId: 'admit-1', eventId: 'event-1', correlationId: 'trace-1', kind: 'admit_plan', approvalId: approval.approvalId }), /stale_plan_binding/);
  }
});

void test('readback closes an otherwise current ordered worker proof', async () => {
  const proof = { lineage: 'a1ae82c8-44d8-4a47-9dfe-3f182eba518a', sequence: 2, token: 'c'.repeat(64) };
  const row = { sequence: 2, revision: 2, scope_epoch: 1, plan_id: null, admission_open: false,
    workflow_sequence: 2, workflow_lineage: proof.lineage, workflow_token: proof.token };
  const head = await lockGoal({ query: () => Promise.resolve({ rows: [row], rowCount: 1 }) }, { scope: gogo, goalId: 'readback' });
  assert.equal(currentOrder(head, proof), true);
  assert.equal(currentOrder({ ...head, recovery_readback: '417d4da7-ac7b-4a05-a616-adcae4dacdb0' }, proof), false);
});

void test('a converted incident resolves the original event ID from the legacy outbox', async () => {
  const path = { scope: gogo, goalId: 'legacy-recovery' };
  const legacy = { id: 'a1ae82c8-44d8-4a47-9dfe-3f182eba518a', reason: 'GOAL_SCHEMA_MISMATCH' } as const;
  const eventId = canonicalDigest({ path, block: legacy });
  const event = { version: 1, path, eventId, commandId: eventId, correlationId: eventId, sequence: 3,
    kind: 'goal_phase', scopeEpoch: 1, occurredAt: '2026-11-20T00:00:00Z',
    reference: { evidenceId: legacy.reason, revision: 3, digest: canonicalDigest(legacy) } };
  const sql = { query: (_statement: string, parameters?: unknown[]) =>
    Promise.resolve(parameters?.includes(eventId) ? { rows: [{ body: event }], rowCount: 1 } : { rows: [], rowCount: 0 }) };
  assert.deepEqual(await workflowBlockRecorded(sql, path, legacy), event);
  const converted = { ...legacy, generation: 1, mode: 'hard', legacyReceipt: true } as const;
  assert.deepEqual(await workflowBlockRecorded(sql, path, converted), event);
  assert.equal(await workflowBlockRecorded(sql, path, { ...converted, reason: 'GOAL_WORKFLOW_CANCELLED' }), null);
});

void test('D2 recovery cuts check the pinned package and ledger before fencing restore', async t => {
  const ledger = await Promise.all(migrations.map(async (name, index) => ({
    ordinal: index + 1, name, digest: sha256(await readFile(new URL(`../../migrations/${name}`, import.meta.url), 'utf8')),
  })));
  const cuts = [
    ['035', 33], ['036', 34], ['037', 35], ['046', 44], ['052', 50], ['053', 51], ['054', 52],
    ['055', 53], ['056', 54], ['057', 55], ['058', 56], ['059', 57], ['060', 58], ['061', 59],
    ['062', 60], ['063', 61], ['064', 62], ['066', 64], ['068', 66], ['069', 67], ['070', 68], ['071', 69], ['072', 70], ['073', 71],
  ] as const;
  for (const [cut, length] of cuts) {
    const approved = ledger.slice(0, length);
    const mismatch = new RegExp(`recovery_${cut}_manifest_mismatch`);
    const badPrefix = new RegExp(`recovery_${cut}_unapproved_prefix`);
    const validation = length >= 44 ? ['validate', 'COMMIT'] : [];
    const cases = [
      ['apply next', approved.slice(0, -1), ['migration', 'ledger', 'restore', 'COMMIT', ...validation], undefined],
      ['verify complete', approved, ['restore', 'COMMIT', ...validation], undefined],
      ['short prefix', approved.slice(0, -2), [], badPrefix],
      ['long prefix', [...approved, { ordinal: length + 1, name: 'extra.sql', digest: '0'.repeat(64) }], [], badPrefix],
      ['wrong ordinal', approved.map((row, i) => i === length - 2 ? { ...row, ordinal: length + 1 } : row), [], mismatch],
      ['wrong name', approved.map((row, i) => i === length - 1 ? { ...row, name: 'wrong.sql' } : row), [], mismatch],
      ['wrong digest', approved.map((row, i) => i === length - 1 ? { ...row, digest: '0'.repeat(64) } : row), [], mismatch],
    ] as const;
    for (const [label, history, expected, refusal] of cases) await t.test(`${cut} ${label}`, async () => {
      const writes: string[] = [];
      const pool: ConnectionPool = { end: () => Promise.resolve(), connect: () => Promise.resolve({
        release() {},
        query(statement, params) {
          if (statement.startsWith('SELECT ordinal')) return Promise.resolve({ rows: [...history], rowCount: history.length });
          if (statement.startsWith('SELECT v2.begin_registry_restore()')) writes.push('restore');
          if (statement.startsWith('INSERT INTO public.v2_migration_history')) {
            const last = approved.at(-1)!;
            assert.deepEqual(params, [last.ordinal, last.name, last.digest]);
            writes.push('ledger');
          }
          if (sha256(statement) === approved.at(-1)!.digest) writes.push('migration');
          if (statement.startsWith('ALTER TABLE v2.goal_evidence_bindings VALIDATE CONSTRAINT')) writes.push('validate');
          if (statement === 'COMMIT') writes.push('COMMIT');
          return Promise.resolve({ rows: [], rowCount: null });
        },
      }) };
      const migration = migrate(pool, undefined, `recovery/${cut}`);
      if (refusal) await assert.rejects(migration, refusal);
      else await migration;
      assert.deepEqual(writes, expected);
    });
  }
});

void test('0039 commits the forward ledger before validating and retries interrupted validation', async () => {
  const prefix = migrations.slice(0, migrations.indexOf('0039_company_goal_evidence.sql'));
  const history = await Promise.all(prefix.map(async (name, index) => ({
    ordinal: index + 1, name: String(name), digest: sha256(await readFile(new URL(`../../migrations/${name}`, import.meta.url))),
  })));
  let committed = false;
  let validating = 0;
  let installed = 0;
  const pool: ConnectionPool = { end: () => Promise.resolve(), connect: () => Promise.resolve({
    release() {}, query(statement, parameters = []) {
      if (statement.startsWith('SELECT ordinal')) return Promise.resolve({ rows: [...history], rowCount: history.length });
      if (statement.includes('ADD CONSTRAINT goal_evidence_binding_scope')) {
        installed++;
        assert.match(statement, /ADD CONSTRAINT goal_evidence_binding_scope\s+CHECK[^;]+ NOT VALID;/);
      }
      if (statement.startsWith('INSERT INTO public.v2_migration_history')) {
        const [ordinal, name, digest] = parameters as [number, string, string];
        history.push({ ordinal, name, digest });
      }
      if (statement === 'COMMIT') committed = true;
      if (statement.includes('VALIDATE CONSTRAINT goal_evidence_binding_scope')) {
        assert.equal(committed, true);
        if (++validating === 1) throw new Error('validation_interrupted');
      }
      return Promise.resolve({ rows: [], rowCount: 0 });
    },
  }) };
  await assert.rejects(migrate(pool, undefined, 'recovery/039'), /validation_interrupted/);
  await migrate(pool);
  assert.equal(validating, 2);
  assert.equal(installed, 1);
  assert.equal(history.length, migrations.length);
});
