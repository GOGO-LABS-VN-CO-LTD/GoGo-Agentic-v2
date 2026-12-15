import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { cp, mkdtemp, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import { z } from 'zod';
import {
  callerGrantRef, callerGrantReissueBytes, CallerGrantReissueReceiptSchema, NewCallerGrantReissueReceiptSchema,
  type CallerGrantReissueClaims,
} from '../../src/contracts/caller-grant-reissue.ts';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import { EventSchema } from '../../src/contracts/domain.ts';
import { SignedRunRenewalSchema } from '../../src/contracts/run-renewal.ts';
import { digest, id, revision } from '../../src/contracts/scope.ts';
import { PilotCustodyPlanSchema } from '../../src/entry/g5-pilot-custody.ts';
import { goalKey } from '../../src/persistence/commands.ts';
import { transaction, withConnection } from '../../src/persistence/postgres.ts';
import { admittedSuccessorSchema, seedEmptyPublishLedger } from '../fixtures/g5-claim-successor.ts';
import type { TransitionFixture } from './g5-deployment-transition.ts';
import { pilotArtifactSigner } from './g5-pilot.ts';
import { callerReissueBaseSha } from '../../tools/trusted-admission/temporal-pilot.ts';

const exec = promisify(execFile);
type CurrentReceipt = z.infer<typeof NewCallerGrantReissueReceiptSchema>;

type ReissueFixture = TransitionFixture & {
  mode: 'caller-resume' | 'caller-proofs' | 'caller-legacy-resume';
  predecessor: string;
  predecessors: Record<'goal.create' | 'goal.control.owner' | 'goal.read', ReturnType<typeof callerGrantRef>>;
  rootIds: string[];
  checkpointBefore: unknown;
  fromCustody: { custodyPath: string; checksum: string };
  setCustody(path: string, digest: string): void;
  baseCli(release: string, verb: string, ...args: string[]): Promise<string>;
  replayCreate(successor: ReturnType<typeof callerGrantRef>): Promise<unknown>;
  modelCalls(): Promise<string>;
};

export async function checkoutCallerReissueBase(t: TestContext, source: string, override?: string) {
  const git = async (cwd: string, ...args: string[]) => (await exec('git', ['--no-replace-objects', ...args],
    { cwd, signal: t.signal })).stdout.trim();
  try {
    if (override) {
      const release = await realpath(override);
      assert.equal(await git(release, 'rev-parse', 'HEAD'), callerReissueBaseSha);
      assert.equal(await git(release, 'status', '--porcelain', '--untracked-files=no'), '');
      return release;
    }
    const release = await realpath(await mkdtemp(join(tmpdir(), 'g5-caller-reissue-base-')));
    t.after(() => rm(release, { recursive: true, force: true }));
    await git(release, 'init', '--quiet', '--template=');
    // The protected executor can ship only the candidate HEAD. Import the historical
    // commit and its complete tree into the private release, without fetching its history.
    const pack = await readFile(new URL('../fixtures/caller-reissue-046e8b4.pack', import.meta.url));
    execFileSync('git', ['index-pack', '--stdin'], { cwd: release, input: pack, stdio: ['pipe', 'pipe', 'pipe'] });
    await writeFile(join(release, '.git', 'shallow'), callerReissueBaseSha + '\n');
    await git(release, 'checkout', '--quiet', '--detach', callerReissueBaseSha);
    assert.equal(await git(release, 'rev-parse', 'HEAD'), callerReissueBaseSha);
    const lock = (directory: string) => readFile(join(directory, 'package-lock.json'));
    assert.deepEqual(await lock(release), await lock(source), 'base checkout requires its own installed dependencies');
    await cp(await realpath(join(source, 'node_modules')), join(release, 'node_modules'),
      { recursive: true, verbatimSymlinks: true });
    return release;
  } catch (cause) {
    throw new Error('caller_reissue_base_checkout: required Git commit ' + callerReissueBaseSha, { cause });
  }
}

export async function exerciseCallerGrantReissue(t: TestContext, fixture: ReissueFixture) {
  const { target, admin, file, configCli, plan, approvalId, logicalRunId, ownerKey, predecessor, predecessors, fromCustody } = fixture;
  const legacy = fixture.mode === 'caller-legacy-resume';
  const failBefore = legacy && process.env.G5_TEST_CALLER_REISSUE_FAIL_BEFORE === '1';
  // Apply only this test file to 70ca5f5 and set this flag to capture the expired R1 denial.
  const chainFailBefore = legacy && process.env.G5_TEST_CALLER_REISSUE_CHAIN_FAIL_BEFORE === '1';
  const baseRelease = legacy
    ? await checkoutCallerReissueBase(t, process.cwd(), process.env.G5_TEST_CALLER_REISSUE_BASE_RELEASE) : undefined;
  const [scope, goalId] = goalKey(plan.path);
  const settings = target.dispatch!;
  let custody = fromCustody;
  const cli = (verb: string, ...args: string[]) => configCli(target, verb, ...args);
  const query = (statement: string, parameters: unknown[] = []) => withConnection(admin, sql => sql.query(statement, parameters));
  const callerIds = Object.values(predecessors).map(ref => ref.grantId);
  const historicalIds = [...callerIds, ...fixture.rootIds];
  const { rows: [expiry] } = await query(`SELECT count(*)::int AS total,
    count(*) FILTER (WHERE expires_at<=clock_timestamp())::int AS expired
    FROM v2.grants WHERE scope_id=$1 AND grant_id=ANY($2::text[])`, [scope, historicalIds]);
  assert.deepEqual(expiry, { total: 6, expired: 6 });
  assert.equal(plan.revision, 2);
  const snapshot = async () => ({
    roots: (await query('SELECT * FROM v2.grants WHERE scope_id=$1 AND grant_id=ANY($2::text[]) ORDER BY grant_id',
      [scope, historicalIds])).rows,
    create: (await query("SELECT body FROM v2.inbox WHERE (scope_id,goal_id)=($1,$2) AND body->>'sequence'='1'", [scope, goalId])).rows,
    plan: (await query('SELECT * FROM v2.plan_versions WHERE (scope_id,goal_id)=($1,$2)', [scope, goalId])).rows,
    approval: (await query('SELECT * FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)', [scope, goalId])).rows,
    calls: await fixture.modelCalls(),
  });
  const baseline = await snapshot();
  const grantCounts = z.object({ grants: revision, epochs: revision, receipts: revision });
  const readCounts = async () => grantCounts.parse((await query(`SELECT
    (SELECT count(*)::int FROM v2.grants WHERE scope_id=$1) AS grants,
    (SELECT count(*)::int FROM v2.grant_epochs WHERE scope_id=$1) AS epochs,
    (SELECT count(*)::int FROM v2.caller_grant_reissue_receipts WHERE scope_id=$1) AS receipts`, [scope])).rows[0]);
  const empty = { grants: 0, epochs: 0, receipts: 0 };

  const ownerPrivate = await file('reissue-owner.key', ownerKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const ownerPublic = await file('reissue-owner.pub', ownerKey.publicKey.export({ type: 'spki', format: 'pem' }));
  const signer = pilotArtifactSigner(dirname(ownerPrivate), ownerPrivate, ownerPublic, t.signal);
  const kinds = ['approval', 'agent', 'repository'] as const;
  const exportRenewal = (kind: (typeof kinds)[number]) =>
    cli('renew-export', goalId, kind, 'new-' + kind, 'renew-' + kind, 'renew-nonce-' + kind, '1200');
  let approvalRenewal: string | undefined;
  if (fixture.mode === 'caller-resume') {
    fixture.setCustody(fromCustody.custodyPath, fromCustody.checksum);
    await assert.rejects(cli('resume-checkpoint', goalId), /BLOCKED grant_lookup/u);
    await fixture.prepareTargetCustody();
    approvalRenewal = await signer('renew', 'approval', await exportRenewal('approval'));
    const expectDenial = async (operation: keyof typeof predecessors, verb: string, ...args: string[]) => {
      let decisionId: string | undefined;
      let denial: unknown;
      await assert.rejects(cli(verb, goalId, ...args), (error: { stderr?: string }) => {
        denial = error;
        decisionId = /^denied ([0-9a-f]{64})$/mu.exec(error.stderr ?? '')?.[1];
        return Boolean(decisionId);
      });
      assert.deepEqual((await query(`SELECT operation,code,outcome,grant_id FROM v2.policy_decisions WHERE decision_id=$1`, [decisionId])).rows,
        [{ operation, code: 'grant_invalid_or_expired', outcome: 'deny', grant_id: predecessors[operation].grantId }]);
      return denial;
    };
    await expectDenial('goal.control.owner', 'renew', approvalRenewal);
    await expectDenial('goal.read', 'resume-checkpoint');
    t.diagnostic('RED via production wrapper: FROM → grant_lookup, renew and resume-checkpoint → grant_invalid_or_expired');
  }

  let beforeCounts = await readCounts();
  assert.equal(beforeCounts.receipts, 0);
  const counts = async () => {
    const current = await readCounts();
    return { grants: current.grants - beforeCounts.grants, epochs: current.epochs - beforeCounts.epochs,
      receipts: current.receipts - beforeCounts.receipts };
  };

  const head = z.object({ workflow_lineage: z.uuid(), generation: revision, transition: digest, now: z.date() })
    .parse((await query(`SELECT h.workflow_lineage,h.recovery_generation::int AS generation,r.receipt_id AS transition,
      clock_timestamp() AS now FROM v2.goal_heads h CROSS JOIN v2.deployment_transition_receipts r
      WHERE (h.scope_id,h.goal_id)=($1,$2)`, [scope, goalId])).rows[0]);
  const baseClaims = {
    version: 1, action: 'reissue-caller-grants', environmentId: target.environmentId, policyDigest: target.policyDigest,
    transitionReceiptId: head.transition, owner: target.identities.owner.subject, ownerEpoch: target.identities.owner.epoch,
    path: plan.path, runId: settings.runId, logicalRunId, workflowLineage: head.workflow_lineage,
    expectedGeneration: head.generation, planDigest: planDigest(plan), approvalId, predecessors,
    nonce: 'reissue-454', issuedAt: head.now.toISOString(), expiresAt: new Date(head.now.getTime() + 14 * 60_000).toISOString(),
  } as const;
  const rawProof = async (name: string, payload: CallerGrantReissueClaims, key = ownerKey.privateKey) => file(name, JSON.stringify({
    claims: payload, signature: sign(null, callerGrantReissueBytes(payload), key).toString('base64url'),
  }));
  const submit = (input: string) => cli('reissue-caller-grants', goalId, input);
  const configFile = await file('custody-to-config.json', JSON.stringify(target));
  const runKit = (receiptFile: string, source: typeof custody, verb: string, args: readonly string[], cwd?: string) =>
    exec('/bin/sh', ['deploy/g5/host/g5-custody-to.sh', verb, configFile, source.custodyPath, source.checksum,
      receiptFile, ...args], { signal: t.signal, cwd });
  const install = async (receiptFile: string, priorFile?: string, cwd?: string) => {
    const kit = (verb: string, ...args: string[]) => runKit(receiptFile, custody, verb, args, cwd);
    const prior = priorFile ? [priorFile] : [];
    const proposed = (await kit('propose', ...prior)).stdout;
    const proposal = PilotCustodyPlanSchema.parse(JSON.parse(proposed));
    const proposedFile = await file('custody-proposal.json', proposed);
    // Use the same interactive review entrypoint while feeding the verified fixture digest.
    const review = exec('/bin/sh', ['deploy/g5/host/g5-custody-to.sh', 'review', proposedFile], { signal: t.signal, cwd });
    review.child.stdin?.end(proposal.planDigest + '\n');
    const approval = (await review).stdout.trim();
    assert.equal(approval, proposal.planDigest);
    const installed = await kit('install', approval, ...prior);
    const exports = /^export G5_APPROVED_CUSTODY_PLAN='([^']+)'\nexport G5_APPROVED_CUSTODY_DIGEST='([0-9a-f]{64})'\n$/u.exec(installed.stdout);
    assert.ok(exports?.[1] && exports[2]);
    fixture.setCustody(exports[1], exports[2]);
    return { custodyPath: exports[1], checksum: exports[2] };
  };

  let claims: typeof baseClaims & { priorReceiptDigest?: string } = baseClaims;
  let priorFile: string | undefined;
  let priorReceipt: ReturnType<typeof CallerGrantReissueReceiptSchema.parse> | undefined;
  const { 'goal.create': originalCreate, ...legacyPredecessors } = predecessors;
  const legacyClaims = { ...baseClaims, predecessors: legacyPredecessors, nonce: 'reissue-454-legacy',
    expiresAt: new Date(head.now.getTime() + 30_000).toISOString() };
  const proofWindow = async (ttlMs: number) => {
    const now = z.date().parse((await query('SELECT clock_timestamp() AS now')).rows[0]?.now);
    return { issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + ttlMs).toISOString() };
  };
  if (legacy) {
    const unbound = async () => assert.deepEqual((await query(`SELECT
      (SELECT count(*)::int FROM v2.request_bindings WHERE (scope_id,goal_id)=($1,$2)) AS bindings,
      (SELECT count(*)::int FROM v2.request_revisions WHERE (scope_id,request_id)=($1,$3)) AS revisions`,
    [scope, goalId, settings.runId])).rows, [{ bindings: 0, revisions: 0 }]);
    await unbound();
    assert.ok(baseRelease);
    const redCli = fixture.baseCli.bind(null, baseRelease);
    const baseSigner = pilotArtifactSigner(dirname(ownerPrivate), ownerPrivate, ownerPublic, t.signal, baseRelease);
    const legacyProof = await baseSigner('reissue-caller-grants', 'legacy', legacyClaims);
    const legacyBytes = await redCli('reissue-caller-grants', goalId, legacyProof);
    priorReceipt = CallerGrantReissueReceiptSchema.parse(JSON.parse(legacyBytes));
    priorFile = await file('legacy-receipt.json', legacyBytes);
    custody = await install(priorFile, undefined, baseRelease);
    const legacyCustody = custody;
    const custodyBytes = await readFile(legacyCustody.custodyPath);
    fixture.setCustody(custody.custodyPath, custody.checksum);
    let denial: unknown;
    let decisionId: string | undefined;
    await assert.rejects(redCli('renew-export', goalId, 'approval', 'new-approval', 'renew-approval', 'renew-nonce-approval', '1200'),
      /BLOCKED renewal_request_revision/u);
    await assert.rejects(redCli('prepare', '--bind-legacy'), (error: { stdout?: string; stderr?: string }) => {
      denial = error;
      assert.equal(error.stdout, '');
      decisionId = /^BLOCKED bind_legacy_goal_create grant_invalid_or_expired decision=([0-9a-f]{64})$/mu.exec(error.stderr ?? '')?.[1];
      return Boolean(decisionId);
    });
    assert.deepEqual((await query(`SELECT operation,code,outcome,grant_id FROM v2.policy_decisions WHERE decision_id=$1`, [decisionId])).rows,
      [{ operation: 'goal.create', code: 'grant_invalid_or_expired', outcome: 'deny', grant_id: originalCreate.grantId }]);
    await unbound();
    t.diagnostic(JSON.stringify({ stage: 'prepare --bind-legacy', decisionId, code: 'grant_invalid_or_expired',
      grantId: originalCreate.grantId, renewExport: 'renewal_request_revision', priorProofDigest: priorReceipt.proofDigest }));
    if (failBefore) throw denial;

    assert.deepEqual(await counts(), { grants: 2, epochs: 2, receipts: 1 });
    beforeCounts = await readCounts();
    claims = { ...baseClaims, predecessors: { ...priorReceipt.successors, 'goal.create': originalCreate },
      priorReceiptDigest: canonicalDigest(priorReceipt) };
    const live = await signer('reissue-caller-grants', 'still-live', claims);
    const successorIds = Object.values(priorReceipt.successors).map(ref => ref.grantId);
    const readLegacyGrants = () => query(`SELECT * FROM v2.grants
      WHERE scope_id=$1 AND grant_id=ANY($2::text[]) ORDER BY grant_id`, [scope, successorIds]);
    const legacyRows = (await readLegacyGrants()).rows;
    assert.equal(legacyRows.length, 2);
    // Read back the DB clock, then retry without editing the old grants or receipt.
    const expired = async () => (await query(`SELECT 1 WHERE $1::timestamptz<=clock_timestamp()`,
      [priorReceipt!.claims.expiresAt])).rowCount === 1;
    assert.equal(await expired(), false, 'legacy successors must still be live for the denial');
    await assert.rejects(submit(live), /BLOCKED caller_reissue_predecessor/u);
    assert.deepEqual(await counts(), empty);
    while (!await expired()) await delay(50, undefined, { signal: t.signal });
    assert.deepEqual((await query(`SELECT count(*)::int AS total,
      count(*) FILTER (WHERE expires_at<=clock_timestamp())::int AS expired
      FROM v2.grants WHERE scope_id=$1 AND grant_id=ANY($2::text[])`,
    [scope, [originalCreate.grantId, ...successorIds, ...fixture.rootIds]])).rows, [{ total: 6, expired: 6 }]);
    assert.equal(await readFile(priorFile, 'utf8'), legacyBytes);
    assert.deepEqual(await readFile(legacyCustody.custodyPath), custodyBytes);
    assert.deepEqual(await submit(legacyProof), priorReceipt);
    assert.deepEqual((await readLegacyGrants()).rows, legacyRows);
    assert.deepEqual(await counts(), empty);
    claims = { ...claims, ...await proofWindow(14 * 60_000) };
    const valid = await signer('reissue-caller-grants', 'revoke-check', claims);
    // Fixture only: project one denial at a time in the restored DB without
    // editing the original grant, the old receipt or the shared journal.
    for (const grantId of [legacyPredecessors['goal.control.owner'].grantId, claims.predecessors['goal.read'].grantId]) {
      const sequence = (await query(`INSERT INTO v2.denials (sequence,command_id,scope_id,kind,target_id,entry_hash)
        SELECT coalesce(max(sequence),0)+1,$1,$2,'revoke_grant',$3,$4 FROM v2.denials RETURNING sequence`,
      ['fixture-revoke-' + grantId, scope, grantId, canonicalDigest(grantId)])).rows[0]?.sequence;
      assert.ok(sequence);
      try {
        await assert.rejects(submit(valid), /BLOCKED caller_reissue_predecessor/u);
        assert.deepEqual(await counts(), empty);
      } finally { await query('DELETE FROM v2.denials WHERE sequence=$1', [sequence]); }
    }
    const badSource = await signer('reissue-caller-grants', 'wrong-receipt', { ...claims, priorReceiptDigest: 'f'.repeat(64) });
    await assert.rejects(submit(badSource), /BLOCKED caller_reissue_prior_receipt/u);
    assert.deepEqual(await counts(), empty);
    const outside = await signer('reissue-caller-grants', 'outside-receipt', { ...claims,
      predecessors: { ...claims.predecessors, 'goal.read': { ...claims.predecessors['goal.read'], grantId: 'pilot-status' } } });
    await assert.rejects(submit(outside), /BLOCKED caller_reissue_prior_receipt/u);
    assert.deepEqual(await counts(), empty);
    claims = { ...claims, ...await proofWindow(30_000) };
  }

  const proof = await signer('reissue-caller-grants', 'reissue', claims);
  if (fixture.mode === 'caller-proofs') {
    const reject = async (input: string, reason: string) => {
      await assert.rejects(submit(input), new RegExp('BLOCKED ' + reason, 'u'));
      assert.deepEqual(await counts(), empty);
    };
    for (const [updates, reason] of [
      [{ path: { ...claims.path, goalId: 'other-goal' } }, 'caller_reissue_binding'],
      [{ workflowLineage: '614776bd-c42a-4cfb-a2bf-268a8545f65f' }, 'caller_reissue_goal_head'],
      [{ expectedGeneration: claims.expectedGeneration + 1 }, 'caller_reissue_goal_head'],
      [{ approvalId: approvalId + '-other' }, 'caller_reissue_plan_approval'],
      [{ policyDigest: 'f'.repeat(64) }, 'caller_reissue_binding'],
      [{ transitionReceiptId: 'f'.repeat(64) }, 'caller_reissue_transition'],
      [{ owner: { actorId: 'another-owner', principalId: 'another-owner' } }, 'caller_reissue_owner'],
      [{ predecessors: { ...predecessors, 'goal.control.owner': { ...predecessors['goal.control.owner'],
        grantId: fixture.rootIds[0]! } } }, 'caller_reissue_predecessor'],
    ] as const) {
      await reject(await signer('reissue-caller-grants', 'negative', { ...claims, ...updates }), reason);
    }
    await reject(await rawProof('wrong-signature.json', claims, generateKeyPairSync('ed25519').privateKey), 'caller_reissue_signature');
    await reject(await rawProof('expired-reissue.json', { ...claims, issuedAt: '2000-01-01T00:00:00.000Z',
      expiresAt: '2000-01-01T00:05:00.000Z' }), 'caller_reissue_expired');

    const { rows: [owner] } = await query(`SELECT purposes::text[] FROM v2.memberships
      WHERE (scope_id,actor_id,principal_id)=($1,$2,$3)`, [scope, claims.owner.actorId, claims.owner.principalId]);
    const purposes = z.array(id).parse(owner?.purposes);
    const setPurposes = (purposes: string[]) => query(`UPDATE v2.memberships SET purposes=$4::v2.id[]
      WHERE (scope_id,actor_id,principal_id)=($1,$2,$3)`, [scope, claims.owner.actorId, claims.owner.principalId, purposes]);
    await setPurposes(purposes.filter(purpose => purpose !== 'planning'));
    try { await reject(proof, 'caller_reissue_membership'); }
    finally { await setPurposes(purposes); }

    // Fail the durable append after all three grant inserts, then retry the same proof.
    await query(`CREATE FUNCTION public.fail_caller_reissue_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'fixture reissue receipt failure'; END $$;
      CREATE TRIGGER fail_caller_reissue_receipt BEFORE INSERT ON v2.caller_grant_reissue_receipts
      FOR EACH ROW EXECUTE FUNCTION public.fail_caller_reissue_receipt()`);
    try { await reject(proof, 'caller_reissue_failed'); }
    finally { await query('DROP TRIGGER fail_caller_reissue_receipt ON v2.caller_grant_reissue_receipts'); }
  }
  assert.deepEqual(await counts(), empty);
  const [first, second] = await Promise.all([submit(proof), submit(proof)]);
  const receipt = CallerGrantReissueReceiptSchema.parse(first);
  assert.equal(receipt.claims.approvalId, approvalId);
  assert.deepEqual(first, second);
  assert.deepEqual(await submit(proof), receipt);
  const committed = { grants: 3, epochs: 3, receipts: 1 };
  assert.deepEqual(await counts(), committed);
  const durableReceipts = (await query('SELECT body FROM v2.caller_grant_reissue_receipts WHERE scope_id=$1 ORDER BY nonce', [scope])).rows;
  assert.deepEqual(durableReceipts.map(row => row.body), priorReceipt ? [receipt, priorReceipt] : [receipt]);
  if (fixture.mode === 'caller-proofs') {
    const nonceConflict = await signer('reissue-caller-grants', 'nonce-conflict', { ...claims,
      expiresAt: new Date(Date.parse(claims.expiresAt) - 1000).toISOString() });
    await assert.rejects(submit(nonceConflict), /BLOCKED caller_reissue_nonce_conflict/u);
    const spent = await signer('reissue-caller-grants', 'spent', { ...claims, nonce: 'reissue-other-nonce' });
    await assert.rejects(submit(spent), /BLOCKED caller_reissue_predecessor_spent/u);
    assert.deepEqual(await counts(), committed);
    assert.deepEqual(await snapshot(), baseline);
    t.diagnostic(JSON.stringify({ proofDigest: receipt.proofDigest, predecessors, successors: receipt.successors, ...committed }));
    return;
  }

  if (priorReceipt) {
    const repeat = await signer('reissue-caller-grants', 'spent-legacy', { ...claims, nonce: 'spent-legacy' });
    await assert.rejects(submit(repeat), /BLOCKED caller_reissue_predecessor_spent/u);
    assert.deepEqual(await counts(), committed);
  }
  const receiptFile = await file('caller-reissue-receipt.json', JSON.stringify(receipt));
  custody = await install(receiptFile, priorFile);
  let activeReceipt = receipt;
  if (legacy) {
    const beforeBind = baseline.create[0]?.body;
    assert.ok(beforeBind);
    assert.partialDeepStrictEqual(await cli('prepare', '--bind-legacy'), { goalId, logicalRunId, legacyPilotRunId: settings.runId,
      createReceipt: beforeBind, planDigest: claims.planDigest, scopeEpoch: plan.scopeEpoch });
    assert.equal((await query(`SELECT 1 FROM v2.request_bindings WHERE (scope_id,goal_id,request_id)=($1,$2,$3)`,
      [scope, goalId, settings.runId])).rowCount, 1);
    assert.equal((await query(`SELECT 1 FROM v2.request_revisions WHERE (scope_id,request_id,request_revision)=($1,$2,1)`,
      [scope, settings.runId])).rowCount, 1);
    assert.ok('goal.create' in receipt.successors);
    await assert.rejects(fixture.replayCreate(receipt.successors['goal.create']), { code: 'policy_command_receipt_mismatch' });

    const r1 = NewCallerGrantReissueReceiptSchema.parse(receipt);
    const expiryStatus = async (source: CurrentReceipt) => {
      const { rows: [row] } = await query(`SELECT count(*)::int AS total,
        count(*) FILTER (WHERE expires_at<=clock_timestamp())::int AS expired
        FROM v2.grants WHERE scope_id=$1 AND grant_id=ANY($2::text[])`,
      [scope, Object.values(source.successors).map(ref => ref.grantId)]);
      assert.equal(row?.total, 3);
      return row.expired;
    };
    const chainState = async () => ({
      grants: (await query('SELECT * FROM v2.grants WHERE scope_id=$1 ORDER BY grant_id', [scope])).rows,
      epochs: (await query('SELECT * FROM v2.grant_epochs WHERE scope_id=$1 ORDER BY grant_id', [scope])).rows,
      receipts: (await query('SELECT * FROM v2.caller_grant_reissue_receipts WHERE scope_id=$1 ORDER BY nonce', [scope])).rows,
      custody: await readFile(custody.custodyPath),
    });
    const deny = async (input: string, reason: string) => {
      const before = await chainState();
      await assert.rejects(submit(input), new RegExp('BLOCKED ' + reason + '\\b', 'u'));
      assert.deepEqual(await chainState(), before);
    };
    const nextClaims = async (source: CurrentReceipt, nonce: string, ttlMs: number) => ({
      ...claims, nonce, ...await proofWindow(ttlMs), priorReceiptDigest: canonicalDigest(source), predecessors: source.successors,
    });
    const rollover = async (source: CurrentReceipt, sourceFile: string, nonce: string) => {
      const firstLink = nonce === 'reissue-467-r2';
      if (firstLink && !chainFailBefore) {
        const liveClaims = await nextClaims(source, 'reissue-467-live', 60_000);
        const live = await signer('reissue-caller-grants', 'current-live', liveClaims);
        assert.equal(await expiryStatus(source), 0, 'all three prior grants must still be live');
        await deny(live, 'caller_reissue_predecessor');
      }
      while (await expiryStatus(source) !== 3) await delay(50, undefined, { signal: t.signal });
      const draft = await nextClaims(source, nonce, 14 * 60_000);
      if (!chainFailBefore) {
        const create = draft.predecessors['goal.create'];
        for (const [label, update] of [
          ['digest', { priorReceiptDigest: source.proofDigest }],
          ['revision', { predecessors: { ...draft.predecessors, 'goal.create': { ...create, revision: create.revision + 1 } } }],
          ['epoch', { predecessors: { ...draft.predecessors, 'goal.create': { ...create, revokeEpoch: create.revokeEpoch + 1 } } }],
        ] as const) {
          await deny(await signer('reissue-caller-grants', 'current-' + label, { ...draft, ...update }),
            'caller_reissue_prior_receipt');
        }
        if (firstLink) {
          const revoked = await signer('reissue-caller-grants', 'current-revoked', draft);
          const sequence = (await query(`INSERT INTO v2.denials (sequence,command_id,scope_id,kind,target_id,entry_hash)
            SELECT coalesce(max(sequence),0)+1,$1,$2,'revoke_grant',$3,$4 FROM v2.denials RETURNING sequence`,
          ['fixture-revoke-' + create.grantId, scope, create.grantId, canonicalDigest(create.grantId)])).rows[0]?.sequence;
          assert.ok(sequence);
          try { await deny(revoked, 'caller_reissue_predecessor'); }
          finally { await query('DELETE FROM v2.denials WHERE sequence=$1', [sequence]); }
        } else {
          const mixed = await signer('reissue-caller-grants', 'current-mixed', { ...draft,
            predecessors: { ...draft.predecessors, 'goal.create': r1.successors['goal.create'] } });
          await deny(mixed, 'caller_reissue_predecessor_spent');

          // A separate expired create grant must reach the prior-receipt check.
          const unspent = { ...source.grants['goal.create'], grantId: 'fixture-unspent-create' };
          await withConnection(admin, client => transaction(client, async sql => {
            assert.equal((await sql.query(`INSERT INTO v2.grant_epochs (scope_id,grant_id,revision,revoke_epoch,policy_version)
              SELECT scope_id,$3,revision,revoke_epoch,policy_version FROM v2.grant_epochs WHERE (scope_id,grant_id)=($1,$2)`,
            [scope, create.grantId, unspent.grantId])).rowCount, 1);
            assert.equal((await sql.query(`INSERT INTO v2.grants (scope_id,grant_id,revision,revoke_epoch,policy_version,
              grantor_scope,grantor_actor,grantor_principal,grantee_scope,grantee_actor,grantee_principal,
              capability_id,resource_kind,resource_id,action,purpose,export_allowed,delegation_allowed,
              issued_at,expires_at,body,issued_policy_digest)
              SELECT scope_id,$3,revision,revoke_epoch,policy_version,grantor_scope,grantor_actor,grantor_principal,
                grantee_scope,grantee_actor,grantee_principal,capability_id,resource_kind,resource_id,action,purpose,
                export_allowed,delegation_allowed,issued_at,expires_at,$4,issued_policy_digest
              FROM v2.grants WHERE (scope_id,grant_id)=($1,$2) AND expires_at<=clock_timestamp()`,
            [scope, create.grantId, unspent.grantId, unspent])).rowCount, 1);
          }));
          const mixedUnspent = await signer('reissue-caller-grants', 'current-mixed-unspent', { ...draft,
            predecessors: { ...draft.predecessors, 'goal.create': callerGrantRef(unspent) } });
          await deny(mixedUnspent, 'caller_reissue_prior_receipt');
          await withConnection(admin, client => transaction(client, async sql => {
            await sql.query('DELETE FROM v2.grants WHERE (scope_id,grant_id)=($1,$2)', [scope, unspent.grantId]);
            await sql.query('DELETE FROM v2.grant_epochs WHERE (scope_id,grant_id)=($1,$2)', [scope, unspent.grantId]);
          }));
        }
      }

      const payload = { ...draft, ...await proofWindow(firstLink ? 30_000 : 14 * 60_000) };
      const input = await signer('reissue-caller-grants', nonce, payload);
      const before = await chainState();
      beforeCounts = await readCounts();
      let winner = input;
      let saved: unknown;
      if (firstLink) {
        try { saved = await submit(input); }
        catch (error) {
          if (chainFailBefore) {
            const stderr = z.object({ stdout: z.literal(''), stderr: z.string() }).parse(error).stderr.trim();
            assert.equal(stderr, 'BLOCKED caller_reissue_prior_receipt');
            assert.deepEqual(await chainState(), before);
            t.diagnostic(JSON.stringify({ base: '70ca5f5', stderr, before: beforeCounts, after: await readCounts(),
              priorReceiptDigest: payload.priorReceiptDigest }));
          }
          throw error;
        }
        assert.equal(chainFailBefore, false, 'base unexpectedly accepted expired R1');
      } else {
        const rival = await signer('reissue-caller-grants', 'current-rival', { ...payload, nonce: nonce + '-rival' });
        const attempts = await Promise.allSettled([submit(input), submit(rival)]);
        const accepted = attempts.flatMap((attempt, index) => attempt.status === 'fulfilled' ? [{ index, value: attempt.value }] : []);
        assert.equal(accepted.length, 1);
        saved = accepted[0]?.value;
        winner = accepted[0]?.index === 0 ? input : rival;
        const rejected = attempts[accepted[0]?.index === 0 ? 1 : 0];
        assert.ok(rejected?.status === 'rejected');
        assert.match(String(rejected.reason), /BLOCKED caller_reissue_predecessor_spent/u);
      }
      const next = NewCallerGrantReissueReceiptSchema.parse(saved);
      assert.deepEqual(await counts(), committed);
      assert.equal(next.claims.priorReceiptDigest, canonicalDigest(source));
      assert.deepEqual(next.claims.predecessors, source.successors);
      assert.equal(next.proofDigest, canonicalDigest(next.claims));
      const after = await chainState();
      assert.ok(after.receipts.some(row => row.nonce === next.claims.nonce
        && row.proof_digest === next.proofDigest && canonicalDigest(row.body) === canonicalDigest(next)));
      for (const grant of Object.values(next.grants)) {
        assert.ok(after.grants.some(row => row.grant_id === grant.grantId && row.issued_policy_digest === target.policyDigest
          && canonicalDigest(row.body) === canonicalDigest(grant)));
        assert.ok(after.epochs.some(row => row.grant_id === grant.grantId && Number(row.revision) === grant.revision
          && Number(row.revoke_epoch) === grant.revokeEpoch && row.policy_version === grant.policyVersion));
      }
      for (const kind of ['grants', 'epochs', 'receipts'] as const) {
        assert.deepEqual(after[kind].filter(row => before[kind].some(old =>
          kind === 'receipts' ? old.nonce === row.nonce : old.grant_id === row.grant_id)), before[kind]);
      }
      assert.deepEqual(after.custody, before.custody);
      assert.deepEqual(await submit(winner), next);
      assert.deepEqual(await chainState(), after);
      const conflict = await signer('reissue-caller-grants', 'current-conflict', { ...next.claims,
        expiresAt: new Date(Date.parse(next.claims.expiresAt) - 1000).toISOString() });
      await deny(conflict, 'caller_reissue_nonce_conflict');

      const nextFile = await file(nonce + '.json', JSON.stringify(next));
      const sourceBytes = await readFile(sourceFile);
      if (firstLink) {
        assert.ok(priorFile);
        const { planDigest: pin, ...installedSource } = PilotCustodyPlanSchema.parse(JSON.parse(after.custody.toString('utf8')));
        assert.equal(pin, custody.checksum);
        const create = source.grants['goal.create'];
        const mismatched = { ...installedSource, grants: { ...installedSource.grants,
          'goal.create': { ...create, capability: { ...create.capability, capabilityId: 'different-create' } },
        } };
        const mismatchPin = canonicalDigest(mismatched);
        const mismatchPath = await file('current-custody-mismatch.json', JSON.stringify({ ...mismatched, planDigest: mismatchPin }));
        const mismatchBytes = await readFile(mismatchPath);
        const proposedDigest = canonicalDigest({ ...installedSource, grants: { ...installedSource.grants, ...next.grants } });
        const destination = join(dirname(custody.custodyPath), 'plan-to-' + proposedDigest + '.json');
        for (const verb of ['propose', 'install']) {
          const approval = verb === 'install' ? [proposedDigest] : [];
          for (const [installed, args] of [
            [custody, approval], [custody, [...approval, priorFile]],
            [{ custodyPath: mismatchPath, checksum: mismatchPin }, [...approval, sourceFile]],
          ] as const) {
            await assert.rejects(runKit(nextFile, installed, verb, args), /BLOCKED custody_prior_receipt/u);
            await assert.rejects(stat(destination), { code: 'ENOENT' });
            assert.deepEqual(await chainState(), after);
            assert.deepEqual(await readFile(mismatchPath), mismatchBytes);
            assert.deepEqual(await readFile(sourceFile), sourceBytes);
          }
        }
      }
      const sourceCustody = custody;
      custody = await install(nextFile, sourceFile);
      const installed = PilotCustodyPlanSchema.parse(JSON.parse(await readFile(custody.custodyPath, 'utf8')));
      assert.equal(installed.planDigest, custody.checksum);
      for (const operation of ['goal.create', 'goal.control.owner', 'goal.read'] as const) {
        const body = installed.grants[operation];
        assert.deepEqual(body, next.grants[operation]);
        assert.ok(body?.kind === 'direct');
        assert.deepEqual(callerGrantRef(body), next.successors[operation]);
      }
      assert.deepEqual(await readFile(sourceCustody.custodyPath), after.custody);
      assert.deepEqual(await readFile(sourceFile), sourceBytes);
      t.diagnostic(JSON.stringify({ nonce: next.claims.nonce, receiptDigest: canonicalDigest(next),
        priorReceiptDigest: next.claims.priorReceiptDigest, ...committed }));
      return { receipt: next, file: nextFile };
    };
    const r2 = await rollover(r1, receiptFile, 'reissue-467-r2');
    const r3 = await rollover(r2.receipt, r2.file, 'reissue-467-r3');
    activeReceipt = r3.receipt;
  }
  const drafts = await Promise.all(kinds.map(exportRenewal));
  const renewals = await Promise.all(kinds.map(async (kind, index) => kind === 'approval' && approvalRenewal
    ? approvalRenewal : signer('renew', kind, drafts[index])));
  if (fixture.mode === 'caller-resume') {
    const renewalReceipt = z.object({ event: EventSchema });
    const projection = async () => z.object({ sequence: z.coerce.number(), workflow_sequence: z.coerce.number(),
      admission_open: z.boolean() }).parse((await query(`SELECT h.sequence,h.workflow_sequence,h.admission_open
        FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
        WHERE (h.scope_id,h.goal_id)=($1,$2) AND g.body->>'environmentId'=$3`,
    [scope, goalId, target.environmentId])).rows[0]);
    const observed = [];
    for (const [index, proof] of renewals.entries()) {
      const renewed = renewalReceipt.parse(await cli('renew', goalId, proof));
      const projected = await projection();
      t.diagnostic(JSON.stringify({ renewal: kinds[index], receiptSequence: renewed.event.sequence, ...projected }));
      assert.equal(projected.sequence, projected.workflow_sequence);
      assert.ok(projected.workflow_sequence >= renewed.event.sequence);
      observed.push({ renewed, projected });
    }
    const [first, second, last] = observed;
    assert.ok(first && second && last);
    assert.ok(first.renewed.event.sequence < second.renewed.event.sequence
      && second.renewed.event.sequence < last.renewed.event.sequence);
    assert.equal(last.projected.admission_open, true);

    const firstProof = renewals[0];
    assert.ok(firstProof);
    const { commandId, successorGrantRef } = SignedRunRenewalSchema.parse(JSON.parse(await readFile(firstProof, 'utf8'))).claims;
    const durable = async () => (await query(`SELECT i.body AS event, r.successor,
      (SELECT count(*)::int FROM v2.run_renewals WHERE (scope_id,goal_id,environment_id)=($1,$2,$3)) AS renewals,
      (SELECT count(*)::int FROM v2.grants WHERE (scope_id,grant_id)=($1,$5)) AS successors
      FROM v2.inbox i JOIN v2.run_renewals r USING (scope_id,goal_id,command_id)
      WHERE (r.scope_id,r.goal_id,r.environment_id,r.command_id)=($1,$2,$3,$4)`,
    [scope, goalId, target.environmentId, commandId, successorGrantRef.grantId])).rows;
    const committedRenewal = await durable();
    assert.deepEqual(committedRenewal, [{ event: first.renewed.event, successor: successorGrantRef.grantId, renewals: 3, successors: 1 }]);
    assert.deepEqual(renewalReceipt.parse(await cli('renew', goalId, firstProof)), first.renewed);
    assert.deepEqual(await projection(), last.projected);
    assert.deepEqual(await durable(), committedRenewal);
  } else {
    await fixture.withProjection(target, async () => {
      for (const proof of renewals) {
        const renewed = z.object({ event: z.object({ sequence: revision }) }).parse(await cli('renew', goalId, proof));
        const signal = AbortSignal.any([t.signal, AbortSignal.timeout(15_000)]);
        const projected = () => query(`SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)
          AND sequence=workflow_sequence AND workflow_sequence >= $3`, [scope, goalId, renewed.event.sequence]);
        while (!(await projected()).rowCount) await delay(50, undefined, { signal });
      }
    });
  }
  const checkpoint = z.object({ digest, manifest: z.object({ logicalRunId: id, claimRequestId: id, approvalId: id, planDigest: digest }),
    projection: z.object({ expectedGeneration: revision, resumeFrom: z.literal('claim_successor') }) });
  const ready = checkpoint.parse(await cli('resume-checkpoint', goalId));
  assert.deepEqual(ready.manifest, checkpoint.parse(fixture.checkpointBefore).manifest);
  assert.deepEqual(ready.projection, checkpoint.parse(fixture.checkpointBefore).projection);
  seedEmptyPublishLedger(settings.attempt!.ledgerPath);
  const resumed = admittedSuccessorSchema.parse(await cli('resume-claim', goalId, claims.planDigest, String(plan.scopeEpoch),
    predecessor, ready.digest, String(ready.projection.expectedGeneration), 'reissue-resume'));
  assert.notEqual(resumed.requestId, predecessor);
  assert.partialDeepStrictEqual(resumed, { status: 'resumed', admitted: true, logicalRunId, predecessorRequestId: predecessor,
    expectedGeneration: head.generation, claim: { approvalId, planDigest: claims.planDigest, scopeEpoch: plan.scopeEpoch,
      requestId: resumed.requestId, path: { scope: plan.path.scope, goalId, planId: plan.path.planId } } });
  assert.deepEqual(await snapshot(), baseline);
  t.diagnostic(JSON.stringify({ proofDigest: activeReceipt.proofDigest, successors: activeReceipt.successors,
    grantSnapshotDigest: plan.grantSnapshotDigest, approvalId, status: resumed.status, admitted: resumed.admitted,
    logicalRunId, predecessorRequestId: predecessor, successorRequestId: resumed.requestId,
    rootsPreserved: fixture.rootIds, plannerCallsDelta: 0, criticCallsDelta: 0 }));
}
