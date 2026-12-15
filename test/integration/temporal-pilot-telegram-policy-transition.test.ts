import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, realpath, symlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { z } from 'zod';
import { SignedTelegramTransitionSchema, TelegramTransitionDraftSchema, deploymentTransitionBytes } from '../../src/contracts/deployment-transition.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { pilotEnvironmentId, pilotRolePolicy } from '../../src/contracts/g5-pilot-policy.ts';
import { rolePolicyDigest } from '../../src/contracts/policy.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate } from '../../src/persistence/policy.ts';
import { postgresPool, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import { identityResolver, runPilotCli, type PilotConfig } from '../../tools/g5-pilot.ts';
import { withPilotTopology } from './temporal-topology.ts';

const exec = promisify(execFile);

function barrier() {
  let release!: () => void;
  const promise = new Promise<void>(resolve => { release = resolve; });
  return { promise, release };
}

void test('#350 Telegram cutover preserves history and resumes one committed checkpoint',
  { skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 300_000 }, t =>
    withPilotTopology(t, async ({ files, admin, temporal }) => {
      const sourceDir = join(files.directory, 'default');
      const targetDir = join(files.directory, 'telegram-v3');
      const active = join(files.directory, 'active');
      await Promise.all([mkdir(sourceDir, { mode: 0o700 }), mkdir(targetDir, { mode: 0o700 })]);
      await symlink(sourceDir, active);
      const planning = await files.file('planning.gate', 'closed\n');
      const telegram = await files.file('telegram.gate', 'closed\n');
      const rolePolicy = pilotRolePolicy('telegram-v3');
      const source = { ...files.config, temporal };
      const target = {
        ...source, rolePolicy, policyDigest: rolePolicyDigest(rolePolicy),
        identities: { ...source.identities,
          owner: { ...source.identities.owner, proofFile: join(targetDir, 'owner-proof.json') },
          worker: { ...source.identities.worker, proofFile: join(targetDir, 'worker-proof.json') } },
      };
      const run = (...args: string[]) => exec(process.execPath,
        ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts', files.testPinPath, ...args], { signal: t.signal });
      const command = async (...args: string[]): Promise<unknown> => JSON.parse((await run(...args)).stdout);
      const query = (sql: string, params?: unknown[]) => withConnection(admin, db => db.query(sql, params));
      const deployment = async () => z.object({ policy_digest: z.string() })
        .parse((await query('SELECT policy_digest FROM v2.deployment')).rows[0]).policy_digest;
      const inspect = async () => (await query('SELECT * FROM v2.deployment_transition_receipts')).rows;
      const privateKey = {
        owner: await files.file('owner.key', files.ownerKey.privateKey.export({ format: 'pem', type: 'pkcs8' })),
        worker: await files.file('worker.key', files.workerKey.privateKey.export({ format: 'pem', type: 'pkcs8' })),
      };
      async function sign(command: string, role: 'owner' | 'worker', input: string, output: string) {
        await exec(process.execPath, ['--import', 'tsx', 'tools/g5-owner-sign.ts', command,
          privateKey[role], source.identities[role].publicKeyFile, input, output], { signal: t.signal });
      }
      async function stage(config: typeof source, dir: string) {
        const doc: PilotConfig = { ...config, database: { app: config.database.app, doctor: config.database.doctor } };
        for (const [name, value] of [['commission', config], ['pilot', config], ['doctor', doc]] as const) {
          await writeFile(join(dir, name + '.json'), JSON.stringify(value), { mode: 0o600 });
        }
        await writeFile(join(dir, 'inventory.bin'), await readFile(config.inventory.artifact), { mode: 0o600 });
        for (const role of ['owner', 'worker'] as const) {
          const old = z.object({ claims: z.record(z.string(), z.unknown()) }).parse(
            JSON.parse(await readFile(source.identities[role].proofFile, 'utf8')));
          const claims = { ...old.claims, policyDigest: config.policyDigest };
          Reflect.deleteProperty(claims, 'expiresAt');
          await writeFile(join(dir, role + '-claims.json'), JSON.stringify(claims), { mode: 0o600 });
          if (config !== source) {
            const draft = await files.file(role + '-v3-draft.json',
              JSON.stringify({ ...claims, expiresAt: new Date(Date.now() + 15 * 60_000).toISOString() }));
            await sign('proof', role, draft, config.identities[role].proofFile);
          }
        }
      }

      await stage(source, sourceDir);
      await stage(target, targetDir);
      await command('commission', join(active, 'commission.json'));
      const app = postgresPool((await readFile(source.database.app, 'utf8')).trim(), 1);
      const doctor = postgresPool((await readFile(source.database.doctor, 'utf8')).trim(), 1);
      t.after(async () => { await Promise.all([app.end(), doctor.end()]); });
      const journal = new FileDenialJournal(source.custody.directory, source.custody.witness, await readFile(source.custody.keyFile));
      const ownerV2 = await identityResolver(source, app, journal, doctor)('owner');
      async function denyRead(goalId: string) {
        const gate = new PolicyGate(ownerV2.broker);
        const error = await gate.authorize(ownerV2.context, {
          version: 1, operation: 'goal.read', purpose: 'owner-review', correlationId: goalId,
          resource: { kind: 'goal', scope: source.scope, resourceId: goalId },
        }, { kind: 'read' }, () => Promise.reject(new Error('unexpected read'))).catch((error: unknown) => error);
        assert.ok(error instanceof PolicyDenied);
        return error.decisionId;
      }
      const id = await denyRead('missing-pilot-goal');
      async function scopedReceipt(config: PilotConfig) {
        const owner = await identityResolver(config, app, journal, doctor)('owner');
        return owner.broker.transactions.run(owner.context, { purpose: 'g5-readiness', action: 'read' }, async sql => {
          const { rows: [row] } = await sql.query('SELECT to_jsonb(d) AS body FROM v2.policy_decisions d WHERE decision_id=$1', [id]);
          assert.ok(row?.body);
          return { id, digest: canonicalDigest(row.body) };
        });
      }
      const history = await scopedReceipt(source);
      const v2Doctor = await command('doctor', join(active, 'doctor.json'));
      assert.equal(z.object({ receiptCount: z.string() }).parse(v2Doctor).receiptCount, '1');
      await assert.rejects(run('commission', join(targetDir, 'commission.json')), { code: 1, stderr: /deployment_binding\n$/u });
      assert.equal(await deployment(), source.policyDigest);
      t.diagnostic('Base-compatible commission negative control: deployment_binding; readback=' + source.policyDigest
        + ' history=' + JSON.stringify(history));

      const measure = async () => TelegramTransitionDraftSchema.parse(await command('telegram-transition-baseline', active, sourceDir, targetDir, planning, telegram));
      const proofPath = join(targetDir, 'transition-proof.json');
      // An earlier release retained the terminal ingress flag after projecting complete.
      const historicalPath = { scope: source.scope, goalId: 'lap-one-completed' };
      const historicalOwner = source.identities.owner.subject;
      const historicalKey = [scopeKey(source.scope), historicalPath.goalId];
      await query(`INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)`,
        [...historicalKey, historicalOwner.principalId, historicalOwner.actorId, {
          version: 1, path: historicalPath, owner: historicalOwner, environmentId: source.environmentId,
          phase: 'completed', workflowSequence: 2, projectionLag: 0, objective: 'Historical lap-one Goal',
          createdAt: new Date().toISOString(),
        }]);
      await query(`INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch,sequence,workflow_sequence,
        workflow_phase,workflow_token,workflow_terminal_pending) VALUES ($1,$2,$3,3,2,'completed',$4,true)`,
      [...historicalKey, source.identities.owner.epoch, canonicalDigest(historicalPath)]);
      await assert.rejects(run('telegram-transition-baseline', active, sourceDir, targetDir, planning, telegram),
        { code: 1, stderr: /transition_lanes_active\n$/u });
      await query('UPDATE v2.goal_heads SET workflow_sequence=sequence WHERE (scope_id,goal_id)=($1,$2)', historicalKey);
      let draft = await measure();
      async function publish(overrides: Partial<z.infer<typeof SignedTelegramTransitionSchema>['claims']> = {}) {
        const claims = { ...draft, version: 1, action: 'transition-telegram-policy', nonce: 'telegram-lap-two',
          expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(), ...overrides };
        const input = await files.file('transition-draft.json', JSON.stringify(claims));
        const output = join(await mkdtemp(join(files.directory, 'signed-')), 'proof.json');
        await sign('transition-deployment', 'owner', input, output);
        const signed = await readFile(output);
        await writeFile(proofPath, signed, { mode: 0o600 });
        return signed;
      }
      const args = ['transition-telegram-policy', active, sourceDir, targetDir];
      async function denied(code: string) {
        await assert.rejects(run(...args), { code: 1, stderr: new RegExp(code + '\\n$') });
      }
      await publish({ environmentId: 'different-pilot' });
      await denied('transition_claims');
      await publish();
      await writeFile(telegram, 'open\n');
      await denied('transition_operating_gates');
      await writeFile(telegram, 'closed\n');
      // A durable long-poll request is still active even after the host gate closes.
      await query(`INSERT INTO v2.telegram_polls (bot_id, scope_id, state, request_digest)
        VALUES ('test-bot', $1, 'open', sha256(convert_to('in-flight', 'UTF8')))`, [scopeKey(source.scope)]);
      await denied('transition_lanes_active');
      await query("DELETE FROM v2.telegram_polls WHERE bot_id='test-bot'");
      await denyRead('another-missing-pilot-goal');
      await denied('transition_baseline_drift');
      assert.deepEqual([await deployment(), await realpath(active), (await inspect()).length], [source.policyDigest, sourceDir, 0]);
      draft = await measure();
      const signed = await publish();
      const claims = SignedTelegramTransitionSchema.parse(JSON.parse(signed.toString())).claims;
      const expectedReceipt = sha256(deploymentTransitionBytes(claims));

      const activation = barrier();
      const callers: Promise<unknown>[] = [];
      const committed: Promise<void>[] = [];
      try {
        await withConnection(admin, db => transaction(db, async sql => {
          await sql.query('SELECT pg_advisory_xact_lock(171, 1)');
          callers.push(assert.rejects(run('--crash-after-telegram-commit', ...args), { signal: 'SIGKILL' }));
          for (let caller = 0; caller < 2; caller++) {
            const reached = barrier();
            const result = runPilotCli(args, files.testPinPath, async () => {
              reached.release();
              await activation.promise;
            });
            callers.push(result);
            committed.push(Promise.race([reached.promise, result.then(() => assert.fail('activation barrier skipped'))]));
          }
          for (const caller of [...callers, ...committed]) void caller.catch(() => undefined);
          const deadline = Date.now() + 30_000;
          while (true) {
            const { rows: [row] } = await sql.query(`SELECT count(*)::int AS waiting FROM pg_locks
              WHERE locktype='advisory' AND classid=171 AND objid=1 AND objsubid=2 AND NOT granted`);
            if (row?.waiting === callers.length) break;
            assert.ok(Date.now() < deadline, 'all callers must contend before the first CAS');
            await delay(25, undefined, { signal: t.signal });
          }
          assert.deepEqual((await sql.query('SELECT policy_digest FROM v2.deployment')).rows, [{ policy_digest: source.policyDigest }]);
          assert.equal((await sql.query('SELECT 1 FROM v2.deployment_transition_receipts')).rowCount, 0);
        }));
        await Promise.all([callers[0], ...committed]);
        assert.deepEqual([await deployment(), await realpath(active)], [target.policyDigest, sourceDir]);
        assert.deepEqual((await inspect()).map(row => [row.receipt_id, row.from_policy_digest, row.to_policy_digest]),
          [[expectedReceipt, source.policyDigest, target.policyDigest]]);
        assert.deepEqual(await Promise.all([readFile(planning, 'utf8'), readFile(telegram, 'utf8')]), ['closed\n', 'closed\n']);
        await assert.rejects(run('doctor', join(targetDir, 'doctor.json'), '--telegram-checkpoint'),
          { code: 1, stderr: /transition_active_bundle\n$/u });
        const alias = join(files.directory, 'staged');
        await symlink(targetDir, alias);
        await assert.rejects(run('doctor', join(alias, 'doctor.json'), '--telegram-checkpoint'),
          { code: 1, stderr: /transition_active_bundle\n$/u });
        t.diagnostic('post-commit crash: DB=' + target.policyDigest + ' active=' + source.policyDigest + ' receipt=' + expectedReceipt);

        await publish({ nonce: 'other-checkpoint' });
        await denied('transition_deployment_binding');
        await publish({ baseline: { ...claims.baseline, receiptCount: '3' } });
        await denied('transition_receipt');
        assert.equal(await realpath(active), sourceDir);
        await writeFile(proofPath, signed);
      } finally {
        activation.release();
        await Promise.allSettled(callers);
      }
      const raced = await Promise.all(callers.slice(1));
      assert.deepEqual(raced[0], raced[1]);
      assert.deepEqual(raced.map(value => z.object({ receiptId: z.string() }).parse(value).receiptId), [expectedReceipt, expectedReceipt]);
      assert.equal((await inspect()).length, 1);
      assert.equal(await realpath(active), targetDir);
      assert.equal(z.object({ receiptId: z.string() }).parse(await command(...args)).receiptId, expectedReceipt);

      for (const role of ['owner', 'worker'] as const) {
        const path = target.identities[role].proofFile;
        const current = await readFile(path);
        await writeFile(path, await readFile(source.identities[role].proofFile));
        await assert.rejects(run('doctor', join(active, 'doctor.json'), '--telegram-checkpoint'),
          { code: 1, stderr: new RegExp(role + '_credential\\n$') });
        await writeFile(path, current);
      }
      const ready = z.object({
        owner: z.unknown(), worker: z.unknown(), temporal: z.object({ frontend: z.literal('serving') }),
        checkpoint: z.object({ receipt: z.object({ receiptId: z.string() }),
          baseline: SignedTelegramTransitionSchema.shape.claims.shape.baseline }),
      }).parse(await command('doctor', join(active, 'doctor.json'), '--telegram-checkpoint'));
      assert.deepEqual([ready.owner, ready.worker], [target.identities.owner.subject, target.identities.worker.subject]);
      const worker = await identityResolver(target, app, journal, doctor)('worker');
      assert.equal(worker.context.scopeEpoch, target.identities.worker.epoch);
      const owner = await identityResolver(target, app, journal, doctor)('owner');
      assert.equal(owner.context.scopeEpoch, target.identities.owner.epoch);
      assert.deepEqual(ready.checkpoint.baseline, claims.baseline);
      assert.equal(ready.checkpoint.receipt.receiptId, expectedReceipt);
      assert.deepEqual(await scopedReceipt(target), history);
      t.diagnostic('resumed: DB=' + await deployment() + ' active=' + target.policyDigest + ' receipt=' + expectedReceipt
        + ' history=' + JSON.stringify(history));

      // A later deployment must fence the genuine historical proof as well as a missing receipt.
      await query('UPDATE v2.deployment SET policy_digest=$1 WHERE singleton', ['e'.repeat(64)]);
      await denied('transition_deployment_binding');
      assert.equal(await realpath(active), targetDir);
      assert.deepEqual((await inspect()).map(row => row.receipt_id), [expectedReceipt]);
    }, pilotEnvironmentId, pilotRolePolicy()));
