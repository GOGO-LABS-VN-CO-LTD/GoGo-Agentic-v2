import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { attestCritique } from '../../src/planning/critique-attestation.ts';
import type { CritiqueEntry } from '../../src/planning/critique-ledger.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { claimedCriticHarness } from './fixtures/claimed-attempt.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { handedOff, twoGoalLane } from './telegram-claimed-races.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const state = (code: string) => (error: unknown) => sqlState(error) === code;
const signal = new AbortController().signal;

// TGP-P1b I6 (#574, tgp1b-i6a-decisions.md ruling 4, option C; migration 0131) on real roles. The claimed worker's login
// (v2_app_fixture) cannot call the attested write, assume v2_runtime_admin or v2_critique_writer, take the policy
// mutation fence or insert an Owner answer. The attester's NOINHERIT login (members v2_app, v2_critique_writer) cannot take
// the fence, insert an Owner answer or assume v2_runtime_admin either. Through the trusted boundary (PostgresCritiqueLedger
// on the attester login, writer v2_critique_writer) the claimed critic slots' verdicts commit once; a verdict whose
// reviewer or served model does not match leaves zero attested rows. NOT here: the credential-access denial under the
// actual worker OS UID (host step).
export async function telegramCritiqueAttesterCase(t: TestContext, db: { admin: ConnectionPool; app: ConnectionPool;
  attester: ConnectionPool; journal: DenialJournal; owner: TenantContext }) {
  const began = performance.now();
  const login = (pool: ConnectionPool, roles: readonly string[], work: (sql: Sql) => Promise<unknown>) =>
    withConnection(pool, client => transaction(client, async sql => {
      for (const role of roles) await sql.query(`SET LOCAL ROLE ${role}`);
      await work(sql);
    }));
  const attest = (sql: Sql) => sql.query(
    'SELECT v2.attest_plan_critique(NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::jsonb,NULL::jsonb,NULL::text,NULL::jsonb)');
  const fence = (sql: Sql) => sql.query(`SELECT v2.policy_mutation_fence(0, '${'0'.repeat(64)}')`);
  const answer = (sql: Sql) => sql.query('INSERT INTO v2.owner_question_answers SELECT * FROM v2.owner_question_answers WHERE false');
  const assume = (role: string) => (sql: Sql) => sql.query(`SET LOCAL ROLE ${role}`);
  // The worker login.
  for (const work of [attest, fence, answer, assume('v2_runtime_admin'), assume('v2_critique_writer')]) {
    await assert.rejects(login(db.app, [], work), state('42501'));
  }
  // The attester login, as itself, as v2_app and as the narrow writer.
  for (const roles of [[], ['v2_app'], ['v2_critique_writer']] as const) {
    for (const work of [fence, answer, assume('v2_runtime_admin')]) await assert.rejects(login(db.attester, roles, work), state('42501'));
  }
  await assert.rejects(login(db.attester, ['v2_app'], attest), state('42501'));

  // The trusted boundary: one claimed attempt's critic slots attested by the attester login under the narrow writer.
  const { attempt } = await twoGoalLane(db, 'pg-i6c-attester');
  const claimed = await attempt(601);
  const ready = await handedOff(claimed);
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i6c-attester-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const attestor = fixtureBroker(db.attester, db.journal, true);
  const { compose, ledger } = await claimedCriticHarness(claimed, { turns: ready.turns, facts: ready.facts, directory, attestor,
    writer: 'v2_critique_writer' });
  const scope = scopeKey(claimed.goal.scope);
  const verdicts = async () => z.array(z.object({ body: z.unknown() })).parse((await withConnection(db.admin, sql => sql.query(
    `SELECT body FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2 AND attested AND body->>'kind' = 'verdict'
     ORDER BY entry_id`, [scope, claimed.goal.goalId]))).rows).map(row => row.body as CritiqueEntry);
  assert.deepEqual(await verdicts(), []);
  const review = () => compose(ready.requestDigests, ready.challenger).critic.review(claimed.worker, ready.candidate, ready.critique, signal);
  const reviewed = await review();
  assert.deepEqual([reviewed.kind, 'ready' in reviewed && reviewed.ready], ['reviewed', true], JSON.stringify(reviewed));
  const committed = await verdicts();
  assert.equal(committed.length, ready.requestDigests.length);
  // A replay of the review commits nothing new.
  await review();
  assert.deepEqual(await verdicts(), committed);

  // A verdict whose reviewer or served model differs from the worker's verified critique, even with a process proof,
  // is refused before the narrow write: zero new attested rows.
  const first = committed[0]!;
  assert.equal(first.kind, 'verdict');
  if (first.kind !== 'verdict') throw new Error('unreachable');
  const plan = ready.candidate.plan;
  const reviewer = { ...first.critique.reviewer, actorId: `${first.critique.reviewer.actorId}-other` };
  const servedModel = { ...first.critique.servedModel, model: `${first.critique.servedModel.model}-other` };
  for (const bad of [{ ...first, sessionId: 'session-reviewer', critique: { ...first.critique, reviewer } },
    { ...first, sessionId: 'session-served', critique: { ...first.critique, servedModel } }]) {
    const entry: CritiqueEntry = bad;
    await assert.rejects(ledger.append(claimed.worker, plan, entry, attestCritique(claimed.worker, plan, entry)),
      (error: unknown) => error instanceof Error && error.message === 'critique_attestation_binding_mismatch');
  }
  assert.deepEqual(await verdicts(), committed);
  t.diagnostic(JSON.stringify({ case: 'tgp-i6c-critique-attester', durationMs: Math.round(performance.now() - began) }));
}
