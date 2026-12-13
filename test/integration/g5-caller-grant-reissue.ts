import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFile, realpath } from 'node:fs/promises';
import { dirname } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import { z } from 'zod';
import {
  callerGrantRef, callerGrantReissueBytes, CallerGrantReissueReceiptSchema, type CallerGrant, type CallerGrantReissueClaims,
} from '../../src/contracts/caller-grant-reissue.ts';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import { digest, id, revision } from '../../src/contracts/scope.ts';
import { PilotCustodyPlanSchema } from '../../src/entry/g5-pilot-custody.ts';
import { goalKey } from '../../src/persistence/commands.ts';
import { transaction, withConnection } from '../../src/persistence/postgres.ts';
import { admittedSuccessorSchema, seedEmptyPublishLedger } from '../fixtures/g5-claim-successor.ts';
import type { TransitionFixture } from './g5-deployment-transition.ts';
import { pilotArtifactSigner } from './g5-pilot.ts';

const exec = promisify(execFile);

type ReissueFixture = TransitionFixture & {
  mode: 'caller-resume' | 'caller-proofs' | 'caller-legacy-resume';
  predecessor: string;
  predecessors: Record<'goal.create' | 'goal.control.owner' | 'goal.read', ReturnType<typeof callerGrantRef>>;
  rootIds: string[];
  checkpointBefore: unknown;
  fromCustody: { custodyPath: string; checksum: string };
  setCustody(path: string, digest: string): void;
  baseCli(release: string, verb: string, ...args: string[]): Promise<unknown>;
  modelCalls(): Promise<string>;
};

export async function exerciseCallerGrantReissue(t: TestContext, fixture: ReissueFixture) {
  const { target, admin, file, configCli, plan, approvalId, logicalRunId, ownerKey, predecessor, predecessors, fromCustody } = fixture;
  const [scope, goalId] = goalKey(plan.path);
  const settings = target.dispatch!;
  const legacy = fixture.mode === 'caller-legacy-resume';
  const failBefore = legacy && process.env.G5_TEST_CALLER_REISSUE_FAIL_BEFORE === '1';
  const baseCheckout = legacy ? process.env.G5_TEST_CALLER_REISSUE_BASE_RELEASE : undefined;
  const baseRelease = baseCheckout ? await realpath(baseCheckout) : undefined;
  if (baseRelease) {
    const { stdout } = await exec('git', ['rev-parse', 'HEAD'], { cwd: baseRelease, signal: t.signal });
    assert.equal(stdout.trim(), '046e8b4b23d93e7529cef0b09687e3b91e30aa96');
  }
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
  const install = async (receiptFile: string, priorFile?: string, cwd?: string) => {
    const kit = (verb: string, ...args: string[]) => exec('/bin/sh', ['deploy/g5/host/g5-custody-to.sh',
      verb, configFile, custody.custodyPath, custody.checksum, receiptFile, ...args], { signal: t.signal, cwd });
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
  const refreshClaims = async () => {
    const now = z.date().parse((await query('SELECT clock_timestamp() AS now')).rows[0]?.now);
    claims = { ...claims, issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + 14 * 60_000).toISOString() };
  };
  if (legacy) {
    const unbound = async () => assert.deepEqual((await query(`SELECT
      (SELECT count(*)::int FROM v2.request_bindings WHERE (scope_id,goal_id)=($1,$2)) AS bindings,
      (SELECT count(*)::int FROM v2.request_revisions WHERE (scope_id,request_id)=($1,$3)) AS revisions`,
    [scope, goalId, settings.runId])).rows, [{ bindings: 0, revisions: 0 }]);
    await unbound();
    const fromPlan = PilotCustodyPlanSchema.parse(JSON.parse(await readFile(custody.custodyPath, 'utf8')));
    const { planDigest: pinnedDigest, ...oldPlan } = fromPlan;
    assert.equal(pinnedDigest, custody.checksum);
    let legacyProof: string;
    const redCli = baseRelease ? fixture.baseCli.bind(null, baseRelease) : cli;
    if (failBefore || baseRelease) {
      const baseSigner = pilotArtifactSigner(dirname(ownerPrivate), ownerPrivate, ownerPublic, t.signal, baseRelease);
      legacyProof = await baseSigner('reissue-caller-grants', 'legacy', legacyClaims);
      priorReceipt = CallerGrantReissueReceiptSchema.parse(await redCli('reissue-caller-grants', goalId, legacyProof));
      priorFile = await file('legacy-receipt.json', JSON.stringify(priorReceipt));
      custody = await install(priorFile, undefined, baseRelease);
    } else {
      // Shallow CI/TA checkouts have no base executable. Restore the durable 0087 shape
      // with a signed proof, spent FROM refs and exactly the two old TO grants.
      legacyProof = await rawProof('legacy-proof.json', legacyClaims);
      await assert.rejects(submit(legacyProof), /BLOCKED caller_reissue_legacy_replay_only/u);
      assert.deepEqual(await counts(), empty);
      const legacyDigest = canonicalDigest(legacyClaims);
      const successor = (operation: keyof typeof legacyPredecessors): CallerGrant => {
        const old = oldPlan.grants[operation];
        assert.ok(old?.kind === 'direct');
        return { ...old, grantId: 'g5-caller-' + canonicalDigest({ proofDigest: legacyDigest, operation }),
          issuedAt: legacyClaims.issuedAt, expiresAt: legacyClaims.expiresAt };
      };
      const grants = { 'goal.control.owner': successor('goal.control.owner'), 'goal.read': successor('goal.read') };
      const successors = { 'goal.control.owner': callerGrantRef(grants['goal.control.owner']), 'goal.read': callerGrantRef(grants['goal.read']) };
      const historical = { version: 1, proofDigest: legacyDigest, fromPolicyDigest: fixture.source.policyDigest,
        claims: legacyClaims, committedAt: legacyClaims.issuedAt, grants, successors };
      await withConnection(admin, client => transaction(client, async sql => {
        const scope = plan.path.scope;
        assert.equal(scope.kind, 'organization');
        await sql.query(`SELECT set_config('v2.root_kind','organization',true),set_config('v2.root_id',$1,true),
          set_config('v2.workspace',$2,true),set_config('v2.product',$3,true),set_config('v2.policy',$4,true)`,
        [scope.organizationId, scope.workspaceId, scope.productId, target.policyDigest]);
        for (const grant of Object.values(grants)) await sql.query('SELECT v2.store_policy_grant(v2.policy_grant_row($1))', [grant]);
        await sql.query(`INSERT INTO v2.caller_grant_reissue_receipts
          (environment_id,nonce,scope_id,goal_id,transition_receipt_id,proof_digest,predecessor_control,predecessor_read,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [target.environmentId, legacyClaims.nonce, goalKey(plan.path)[0], goalId, head.transition, legacyDigest,
          legacyPredecessors['goal.control.owner'].grantId, legacyPredecessors['goal.read'].grantId, historical]);
      }));
      priorReceipt = CallerGrantReissueReceiptSchema.parse(historical);
      priorFile = await file('legacy-receipt.json', JSON.stringify(priorReceipt));
      const legacyPlan = { ...oldPlan, policyDigest: target.policyDigest, grants: { ...oldPlan.grants, ...grants } };
      const checksum = canonicalDigest(legacyPlan);
      custody = { checksum, custodyPath: await file('plan-to-' + target.policyDigest + '.json', JSON.stringify({ ...legacyPlan, planDigest: checksum })) };
    }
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
    assert.deepEqual(await submit(legacyProof), priorReceipt);
    assert.deepEqual((await readLegacyGrants()).rows, legacyRows);
    assert.deepEqual(await counts(), empty);
    await refreshClaims();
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
    const secondCutover = await signer('reissue-caller-grants', 'three-as-source', { ...claims, nonce: 'cutover-again',
      priorReceiptDigest: canonicalDigest(receipt), predecessors: receipt.successors });
    await assert.rejects(submit(secondCutover), /BLOCKED caller_reissue_prior_receipt/u);
    assert.deepEqual(await counts(), committed);
    const repeat = await signer('reissue-caller-grants', 'spent-legacy', { ...claims, nonce: 'spent-legacy' });
    await assert.rejects(submit(repeat), /BLOCKED caller_reissue_predecessor_spent/u);
    assert.deepEqual(await counts(), committed);
  }
  const receiptFile = await file('caller-reissue-receipt.json', JSON.stringify(receipt));
  await install(receiptFile, priorFile);
  if (legacy) {
    const beforeBind = baseline.create[0]?.body;
    assert.ok(beforeBind);
    assert.partialDeepStrictEqual(await cli('prepare', '--bind-legacy'), { goalId, logicalRunId, legacyPilotRunId: settings.runId,
      createReceipt: beforeBind, planDigest: claims.planDigest, scopeEpoch: plan.scopeEpoch });
    assert.equal((await query(`SELECT 1 FROM v2.request_bindings WHERE (scope_id,goal_id,request_id)=($1,$2,$3)`,
      [scope, goalId, settings.runId])).rowCount, 1);
    assert.equal((await query(`SELECT 1 FROM v2.request_revisions WHERE (scope_id,request_id,request_revision)=($1,$2,1)`,
      [scope, settings.runId])).rowCount, 1);
  }
  const drafts = await Promise.all(kinds.map(exportRenewal));
  const renewals = await Promise.all(kinds.map(async (kind, index) => kind === 'approval' && approvalRenewal
    ? approvalRenewal : signer('renew', kind, drafts[index])));
  await fixture.withProjection(target, async () => {
    for (const proof of renewals) {
      const renewed = z.object({ event: z.object({ sequence: revision }) }).parse(await cli('renew', goalId, proof));
      const signal = AbortSignal.any([t.signal, AbortSignal.timeout(15_000)]);
      const projected = () => query(`SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)
        AND sequence=workflow_sequence AND workflow_sequence >= $3`, [scope, goalId, renewed.event.sequence]);
      while (!(await projected()).rowCount) await delay(50, undefined, { signal });
    }
  });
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
  t.diagnostic(JSON.stringify({ proofDigest: receipt.proofDigest, successors: receipt.successors,
    grantSnapshotDigest: plan.grantSnapshotDigest, approvalId, status: resumed.status, admitted: resumed.admitted,
    logicalRunId, predecessorRequestId: predecessor, successorRequestId: resumed.requestId,
    rootsPreserved: fixture.rootIds, plannerCallsDelta: 0, criticCallsDelta: 0 }));
}
