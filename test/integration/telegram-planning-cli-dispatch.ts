import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { fileCliJournal } from '../../deploy/g5/host/g5-cli-supervisor.ts';
import { listenPlannerAdapter } from '../../deploy/g5/host/g5-planner-adapter.ts';
import { canonicalDigest, canonicalize, sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import { goalArtifactCollector } from '../../src/context/artifacts.ts';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { DenialReceipt } from '../../src/context/collection.ts';
import { PolicyDenied, PolicyGate } from '../../src/persistence/policy.ts';
import type { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import { provision } from './pg-fixture.ts';
import { claimedPromptOf } from './fixtures/claimed-prompts.ts';
import { blockedBy, holderPid, holdInTransaction, pending } from './fixtures/lock-barrier.ts';
import { planningTestTurnContext } from '../fixtures/telegram-planning-manifest.ts';
import { claimedEvidenceReader, prepareClaimedSynthesis as prepareClaimedTurn } from '../../src/reasoning/claimed-evidence.ts';
import { directInputExpiryRead, directInputExpiryRestore, directInputSwaps } from './fixtures/direct-input-swaps.ts';
import { ClaimedDirectInput, readClaimedDirectInput } from '../../src/persistence/telegram-planning-input.ts';
import { revokeTelegramPlanningDirectInput } from '../../src/persistence/telegram-planning-manifest.ts';
import { ingressRequest } from '../../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import type { PlanningClaimReceipt, PlanningClaimRef } from '../../src/persistence/telegram-planning-claim.ts';
import { ClaimedPlanningStore, CLAIMED_SYNTHESIS_LEASE_MS, startClaimedPlanningTurn } from '../../src/persistence/telegram-planning-start.ts';
import type { ClaimedStart } from '../../src/persistence/telegram-planning-start.ts';
import { ClaimedCliDispatch, cliObservation, ClaimedPlannerDispatch, ClaimedProviderRequests, ClaimedReceiptVerifier, ClaimedReconcilePoll,
  ClaimedReconciler, claimedDispatchCorrelation } from '../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedDispatchOutcome, CliJournal } from '../../src/persistence/telegram-planning-trusted.ts';
import { resolveClaimedPlanBindings } from '../../src/persistence/telegram-planning-authority.ts';
import { readClaimedAssemblyFacts } from '../../src/persistence/telegram-claimed-assembly.ts';
import { assembleClaimedCandidate, claimedCritique, claimedCritiqueRequests } from '../../src/reasoning/claimed-assembly.ts';
import { buildClaimedTurn, TelegramPlanningTurns } from '../../src/persistence/telegram-planning-turns.ts';
import { claimedRuntimeDigestVersion } from '../../src/planning/telegram-claimed-authority.ts';
import { modelIdentity } from '../../src/reasoning/routes.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { runClaimedCritic } from '../../src/reasoning/claimed-planning.ts';
import { critiqueObservationTestRing, testCritiqueObservationSealer } from '../fixtures/critique-observation-double.ts';
import { createPlannerDispatchClient } from '../../src/reasoning/planner-ipc-client.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const denied = (code: string) => (error: unknown) => error instanceof Error && error.message === code;

// TGP-P1b (#574, tgp1b-3c.md Q1, tgp1b-step3-review F-01..F-06) against real roles: four critic slots of the winner's
// attempt, each a claimed turn on the pinned Claude CLI route, prepared and started by the worker (one call, 0 OpenRouter
// micros, on the same G3 window) and dispatched by the launcher supervisor.
// * lost ACK: two concurrent IPC requests and a replay spawn one session; the worker never sees the answer. 0133: the
//   supervisor committed its sealed envelope with the receipt, so the worker settles the succeeded run from that receipt
//   by the envelope digest alone (claimed_turn_state projects nothing else); the worker cannot write a critic observation
//   even with the right digest, and nothing is queued for the reconciler; one settlement.
// * held: the session launched and its exit record was lost; after its lease the poll alerts (route claude_cli), the
//   supervisor's restart reports it ambiguous, nothing is released, nothing respawns.
// * observed: runClaimedCritic starts, dispatches over the socket and settles `observed` from the receipt (no review on
//   the worker's wire); a replay settles from storage.
// The worker, the planner adapter and the verifier cannot reach the CLI entry; the API-only writers refuse a CLI turn.
// Commits four critic starts (window calls +4); the held and the refused revoked start keep their reservations.
export async function telegramPlanningCliDispatchCases(input: {
  admin: ConnectionPool; race?: ConnectionPool | undefined; claims: TelegramPlanningClaims; worker: TenantContext;
  workerBroker: PrincipalBroker<unknown>;
  binding: PlanningClaimsBinding; policy: ClaimedStart['policy']; planning: ClaimedStart['planning'];
  live: { goal: GoalPath; receipt: PlanningClaimReceipt; claimRef: PlanningClaimRef; turn: ClaimedTurn };
  decrypt?: ArtifactDecryptor | undefined;
  // The winner's synthesis store (start cases): its settled, authored reply is what I3 assembles.
  synthesis?: Pick<ClaimedPlanningStore, 'settle'> | undefined;
}) {
  const { admin, claims, worker, workerBroker, binding, live } = input;
  const scope = scopeKey(live.goal.scope);
  const environmentId = binding.environmentId;
  const windowId = claims.budget.windowId;
  const one = async (statement: string, values: unknown[] = []) => withConnection(admin, async sql => (await sql.query(statement, values)).rows[0]);
  const asWorker = (statement: string) => workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, sql => sql.query(statement));
  const asRole = (role: 'v2_planner_adapter' | 'v2_planner_verifier' | 'v2_planner_supervisor', statement: string, values: unknown[] = []) => {
    const [kind, root, workspace, product] = scopeParts(live.goal.scope);
    return withConnection(admin, client => transaction(client, async sql => {
      await sql.query(`SET LOCAL ROLE ${role}`);
      await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true),
        set_config('v2.workspace', $3, true), set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`,
      [kind, root, workspace, product, environmentId]);
      return (await sql.query(statement, values)).rows[0];
    }));
  };
  const superuser = (statement: string, values: unknown[] = []) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    return (await sql.query(statement, values)).rowCount ?? 0;
  }));

  // tgp1b-intake-design.md §1 (#574). The worker's own goal-artifact collector, as the reasoning root builds it, with a
  // file grant port that answers only `evidence.export/verify` and `evidence.read/reason` on the signed Brain with the
  // attempt's pin, and export consent for this worker, Goal and turn evidence only.
  assert.ok(input.decrypt, 'claimed evidence needs the commissioned snapshot decryptor');
  const receipts: DenialReceipt[] = [];
  const claimedEvidence = [live.turn.input, ...live.turn.evidence];
  const signedBrain = claims.providerGrantPolicy.brainId;
  const filePolicy: IngressPolicy = { gate: new PolicyGate(workerBroker),
    grant: async (caller, request) => {
      const pair = `${request.operation}/${request.purpose}`;
      if (caller !== worker || request.resource.kind !== 'brain' || request.resource.resourceId !== signedBrain
        || scopeKey(request.resource.scope) !== scope || (pair !== 'evidence.export/verify' && pair !== 'evidence.read/reason')) return undefined;
      const grant = await input.planning.grantOf({ attemptId: live.receipt.attemptId },
        pair === 'evidence.export/verify' ? 'caller_evidence_export' : 'caller_evidence_read');
      return grant && { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch };
    } };
  const collector = goalArtifactCollector(workerBroker.transactions, input.decrypt, { purposes: { read: 'reason', export: 'verify' },
    receipt: denial => receipts.push(denial), policy: filePolicy,
    consent: (caller, goal, item) => Promise.resolve(caller === worker && goal.goalId === live.goal.goalId
      && claimedEvidence.some(entry => canonicalDigest(entry) === canonicalDigest(item))),
    recovery: { pool: admin, origin: () => Promise.resolve(undefined) } });
  const collect = (items: typeof claimedEvidence, stage: 'export' | 'citation' = 'export') =>
    collector.use(worker, live.goal, items, stage, new AbortController().signal, provenanceManifest);

  // RED (PG-A 51957631450): even with a worker ACL pair on the intake source and document and export consent, the generic
  // path denies the direct input at the policy gate: `grant_invalid_or_expired`, since the attempt holds no grant on the
  // `telegram-intake` Brain. ACL rows cannot fix that. The snapshot files alone export.
  const intakeKey = [scope, live.turn.input.brain, live.goal.goalId];
  const workerAcl = [scopeKey(worker.principal.scope), worker.principal.subject.principalId, worker.principal.subject.actorId];
  await provision(admin, async sql => {
    for (const [table, column, head] of [['source_acl', 'source_id', 'sources'], ['document_acl', 'document_id', 'documents']] as const) {
      await sql.query(`INSERT INTO v2.${table} (scope_id,brain_id,${column},grantee_scope,principal_id,actor_id,acl_revision,export_allowed)
        SELECT scope_id,brain_id,${column},$4,$5,$6,acl_revision,true FROM v2.${head} WHERE (scope_id,brain_id,${column})=($1,$2,$3)`,
      [...intakeKey, ...workerAcl]);
    }
  });
  await assert.rejects(collect([live.turn.input]), (error: unknown) => error instanceof Error && error.message === 'evidence_denied');
  assert.deepEqual(receipts.map(({ stage, code }) => [stage, code]), [['export', 'evidence_denied']]);
  const intakeRequest = await ingressRequest(filePolicy, worker, 'evidence.export',
    { scope: live.goal.scope, kind: 'brain', resourceId: live.turn.input.brain }, 'verify');
  assert.equal(intakeRequest.grant, undefined);
  await assert.rejects(workerBroker.transactions.run(worker, { action: 'export', purpose: 'verify' }, sql =>
    filePolicy.gate.authorizeIn(sql, worker, intakeRequest, { kind: 'read' }, { recheck: () => Promise.resolve(true) })),
  (error: unknown) => error instanceof PolicyDenied && error.code === 'grant_invalid_or_expired');
  // No runtime role deletes an ACL row (v2_provision appends; heads move by revision), so the probe's own pair is removed
  // by the superuser.
  for (const [table, column] of [['source_acl', 'source_id'], ['document_acl', 'document_id']] as const) {
    assert.equal(await superuser(`DELETE FROM v2.${table} WHERE (scope_id,brain_id,${column},principal_id)=($1,$2,$3,$4)`,
      [...intakeKey, workerAcl[1]]), 1, table);
  }
  const files = await collect(live.turn.evidence);
  assert.deepEqual(files.map(item => [item.kind, canonicalDigest(item.ref)]), live.turn.evidence.map(item => ['file', canonicalDigest(item.ref)]));

  // GREEN: the 0128 direct-input definer under the Owner-signed, live authorization releases the canonical input for each
  // signed use; its provenance is the generic projection of the same lineage, reproducible. `exported` is that input
  // plus the collector's files, in turn order.
  const direct = new ClaimedDirectInput(workerBroker.transactions, worker, () => binding);
  const inputManifest = async (use: 'synthesis' | 'challenger' | 'citation') => provenanceManifest([await direct.read(live.claimRef, use)]);
  const [disclosed] = await inputManifest('synthesis');
  assert.ok(disclosed);
  assert.deepEqual([disclosed.kind, canonicalDigest(disclosed.ref)], ['input', canonicalDigest(live.turn.input.ref)]);
  for (const use of ['synthesis', 'challenger', 'citation'] as const) {
    assert.equal(canonicalDigest(await inputManifest(use)), canonicalDigest([disclosed]), use);
  }
  const exportedManifest = [disclosed, ...files];
  assert.equal(canonicalDigest([...await inputManifest('synthesis'), ...await collect(live.turn.evidence)]), canonicalDigest(exportedManifest));
  assert.equal(canonicalDigest(await collect(live.turn.evidence, 'citation')), canonicalDigest(files));
  const directDenied = (code: string) => (error: unknown) => error instanceof Error && error.message === code;
  const readAs = (request: { action: 'read' | 'export'; purpose: string }, use: 'synthesis' | 'challenger' | 'citation',
    claimRef: Pick<PlanningClaimRef, 'attemptId' | 'planId' | 'grantId'> = live.claimRef, bound = binding) =>
    workerBroker.transactions.run(worker, request, sql => readClaimedDirectInput(sql, worker, bound, claimRef, use));
  // A use under another session, another attempt's identifiers, or a route whose facts differ from the bound Goal's input.
  await assert.rejects(readAs({ action: 'read', purpose: 'reason' }, 'synthesis'), directDenied('claimed_direct_input_denied'));
  await assert.rejects(readAs({ action: 'export', purpose: 'verify' }, 'citation'), directDenied('claimed_direct_input_denied'));
  await assert.rejects(readAs({ action: 'read', purpose: 'planning' }, 'citation'), directDenied('claimed_direct_input_denied'));
  await assert.rejects(readAs({ action: 'export', purpose: 'verify' }, 'synthesis', { ...live.claimRef, grantId: `tgp-publish-${'0'.repeat(64)}` }),
    directDenied('claimed_direct_input_denied'));
  await assert.rejects(readAs({ action: 'export', purpose: 'verify' }, 'synthesis', live.claimRef,
    { ...binding, route: { ...binding.route, allowedPaths: [binding.route.allowedPaths[0]!] } }), directDenied('claimed_direct_input_digest'));
  // Each authoritative fact swapped, then restored by the superuser (triggers off): the Goal's objective (digest), the
  // attempt's request revision, the live authorization record (absent, as for an unsigned manifest), the lineage's
  // document revision, the source ACL head, the document's expiry and a tombstone. Every one denies; the restore reads again.
  const intakeDoc = [scope, live.turn.input.brain, live.goal.goalId];
  const authorization = [environmentId, binding.route.routeId, 'direct-input-1'];
  const authorizationRow = await one(`SELECT to_jsonb(z) AS row FROM v2.telegram_planning_input_authorizations z
    WHERE (environment_id, route_id, authorization_id) = ($1,$2,$3)`, authorization);
  assert.ok(authorizationRow?.row);
  for (const { name, swap, restore, code } of directInputSwaps({ scope, brain: live.turn.input.brain, goalId: live.goal.goalId,
    attemptId: live.claimRef.attemptId, authorization: [environmentId, binding.route.routeId, 'direct-input-1'],
    authorizationRow: authorizationRow.row })) {
    const expiry = restore === null ? await one(directInputExpiryRead, intakeDoc) : undefined;
    assert.equal(await superuser(swap[0], [...swap[1]]), 1, name);
    await assert.rejects(direct.read(live.claimRef, 'synthesis'), directDenied(code), name);
    assert.equal(restore === null ? await superuser(directInputExpiryRestore, [...intakeDoc, expiry?.expires_at])
      : await superuser(restore[0], [...restore[1]]), 1, `restore ${name}`);
    assert.equal(canonicalDigest(await inputManifest('synthesis')), canonicalDigest([disclosed]), `restored after ${name}`);
  }
  // The Owner's revocation denies every use and is not undone by the installer; the test restores the row (superuser).
  assert.equal(await revokeTelegramPlanningDirectInput(admin, binding, 'direct-input-1'), true);
  assert.equal(await revokeTelegramPlanningDirectInput(admin, binding, 'direct-input-1'), false);
  for (const use of ['synthesis', 'challenger', 'citation'] as const) {
    await assert.rejects(direct.read(live.claimRef, use), directDenied('claimed_direct_input_denied'), use);
  }
  assert.equal(await superuser(`UPDATE v2.telegram_planning_input_authorizations SET revoked_at = NULL
    WHERE (environment_id, route_id, authorization_id) = ($1,$2,$3)`, authorization), 1);
  assert.equal(canonicalDigest(await inputManifest('citation')), canonicalDigest([disclosed]));
  // The worker writes no authorization row and reads none directly.
  for (const statement of [`SELECT count(*) FROM v2.telegram_planning_input_authorizations`,
    `UPDATE v2.telegram_planning_input_authorizations SET revoked_at = clock_timestamp()`,
    `SELECT v2.telegram_planning_direct_input_facts(NULL::v2.telegram_planning_attempts, 'synthesis')`]) {
    await assert.rejects(asWorker(statement), (error: unknown) => sqlState(error) === '42501', statement);
  }
  assert.deepEqual(exportedManifest.map(item => item.kind), ['input', ...live.turn.evidence.map(() => 'file')]);

  // I2 (tgp1b-intake-design.md §1, §3): the per-attempt claimed reader the reasoning root composes, on real roles. One
  // `use` surface for export, assembly and citation: the stored turn's input through the 0128 definer, its files through
  // the worker's collector with the operation/purpose-restricted grant port; no recovery pool; only the snapshot key
  // opens. Any subset in any order comes back in request order; a ref outside the stored turn, another caller or Goal,
  // or a checkpoint is refused before any read.
  const snapshotOnly: ArtifactDecryptor = (keyId, ciphertext, sealed) => keyId === 'telegram-snapshot-key' && input.decrypt
    ? input.decrypt(keyId, ciphertext, sealed) : Promise.reject(new Error('claimed_evidence_key'));
  const readerDenials: DenialReceipt[] = [];
  const reader = claimedEvidenceReader({ broker: workerBroker, worker, binding: () => binding, claims, planning: input.planning,
    claim: live.claimRef, goal: live.goal, turn: live.turn, exportUse: 'challenger', open: snapshotOnly,
    denials: denial => readerDenials.push(denial) });
  const read = (items: readonly (typeof live.turn.input)[], stage: 'export' | 'assembly' | 'citation') =>
    reader.use(worker, live.goal, items, stage, new AbortController().signal, provenanceManifest);
  const ordered = [live.turn.input, ...live.turn.evidence];
  for (const stage of ['export', 'assembly', 'citation'] as const) {
    assert.equal(canonicalDigest(await read(ordered, stage)), canonicalDigest(exportedManifest), stage);
  }
  assert.equal(canonicalDigest(await read([...ordered].reverse(), 'citation')), canonicalDigest([...exportedManifest].reverse()));
  assert.equal(canonicalDigest(await read(live.turn.evidence, 'citation')), canonicalDigest(files));
  assert.equal(canonicalDigest(await read([live.turn.input], 'citation')), canonicalDigest([disclosed]));
  const foreign = { ...live.turn.evidence[0]!, ref: { ...live.turn.evidence[0]!.ref, digest: sha256('foreign') } };
  for (const [name, call] of [
    ['foreign ref', () => read([foreign], 'citation')],
    ['duplicate ref', () => read([live.turn.input, live.turn.input], 'citation')],
    ['other Goal', () => reader.use(worker, { ...live.goal, goalId: 'tg-' + 'f'.repeat(64) }, ordered, 'citation',
      new AbortController().signal, provenanceManifest)],
    ['other caller', () => reader.use({ ...worker }, live.goal, ordered, 'citation', new AbortController().signal, provenanceManifest)],
  ] as const) await assert.rejects(call(), (error: unknown) => error instanceof Error && error.message === 'claimed_evidence_binding', name);
  assert.deepEqual(readerDenials, []);

  // I2 pre-spend on the live attempt (tgp1b-intake-design.md §1, §4). Non-empty signed acceptance parks after the export
  // and before the turn is stored: no turn, start, handoff or usage row. A restart re-exports and must equal the stored
  // turn: a turn the lane stored with the fixed test context parks on `turn_context_changed`; one the claimed path
  // stored returns unchanged with the same prompt.
  const writes = async () => one(`SELECT (SELECT count(*) FROM v2.telegram_planning_turns WHERE scope_id = $1)::int AS turns,
    (SELECT count(*) FROM v2.telegram_planning_starts WHERE scope_id = $1)::int AS starts,
    (SELECT count(*) FROM v2.telegram_planning_handoffs WHERE scope_id = $1)::int AS handoffs,
    (SELECT count(*) FROM v2.usage_ledger)::int AS usage`, [scope]);
  const writesBefore = await writes();
  const turnStore = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const restart = (signedClaims: TelegramPlanningClaims) => prepareClaimedTurn({ broker: workerBroker, worker, binding: () => binding,
    claims: signedClaims, planning: input.planning, goal: live.goal, open: snapshotOnly, turns: turnStore, receipt: live.receipt,
    route: productionPlannerRoute, signal: new AbortController().signal });
  assert.deepEqual(await restart({ ...claims, requirements: { acceptance: ['AC-1'], contracts: [] } }),
    { kind: 'parked', code: 'unresolved_planning_context' });
  assert.deepEqual(await writes(), writesBefore);
  const again = await restart(claims);
  if (live.turn.context?.promptDigest === planningTestTurnContext('Plan').promptDigest) {
    assert.deepEqual(again, { kind: 'parked', code: 'turn_context_changed' });
  } else {
    assert.equal(again.kind, 'ready');
    assert.ok(again.kind === 'ready' && canonicalDigest(again.turn) === canonicalDigest(live.turn) && again.prompt === claimedPromptOf(live.turn));
  }
  assert.deepEqual(await writes(), writesBefore);

  // I3 (tgp1b-sliceb-design.md §1, tgp1b-intake-design.md §1/§3) on real roles: the candidate is assembled from the sealed
  // planner draft through the claimed reader. The durable inputs come from one worker transaction under the full live
  // check; the settlement and author from the synthesis store; the digests from the one live resolver.
  assert.ok(input.synthesis, 'claimed assembly needs the winner synthesis store');
  const settledSynthesis = await input.synthesis.settle();
  assert.ok(settledSynthesis?.author && settledSynthesis.observationDigest);
  const assemblyFacts = await readClaimedAssemblyFacts(workerBroker.transactions, worker, binding, live.claimRef, live.goal);
  assert.equal(canonicalDigest(assemblyFacts.turn), canonicalDigest(live.turn));
  const assemblyPath = { ...live.goal, planId: live.claimRef.planId };
  const assemblyDigests = await workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, sql =>
    resolveClaimedPlanBindings(sql, worker, assemblyPath, { binding: () => binding, open: () => Promise.reject(new Error('claimed_review_open_unused')) }));
  assert.ok(assemblyDigests);
  const digests = { effectiveConfigDigest: assemblyDigests.effectiveConfigDigest,
    grantSnapshotDigest: assemblyDigests.grantSnapshotDigest, budgetPolicyDigest: assemblyDigests.budgetPolicyDigest };
  const assemblyDenials: DenialReceipt[] = [];
  const synthesisReader = claimedEvidenceReader({ broker: workerBroker, worker, binding: () => binding, claims, planning: input.planning,
    claim: live.claimRef, goal: live.goal, turn: live.turn, exportUse: 'synthesis', open: snapshotOnly,
    denials: denial => assemblyDenials.push(denial) });
  const assemblyInput = { claims: assemblyFacts.claims, manifestDigest: assemblyFacts.manifestDigest, binding, receipt: live.receipt,
    request: { revision: live.receipt.requestRevision, digest: live.receipt.requestDigest }, goal: live.goal, head: assemblyFacts.head,
    worker: worker.principal.subject, membershipEpoch: worker.scopeEpoch, scopeEpoch: worker.scopeEpoch, turn: assemblyFacts.turn,
    facts: assemblyFacts.facts, route: productionPlannerRoute, settlement: settledSynthesis.usage, outputDigest: settledSynthesis.outputDigest,
    observationDigest: settledSynthesis.observationDigest, author: settledSynthesis.author, replyDigest: canonicalDigest(settledSynthesis.output),
    ownerQuestions: [], digests, context: worker, reply: settledSynthesis.output, signal: new AbortController().signal };
  // RED: the generic goal-artifact collector cannot read the direct input (no grant on the intake Brain).
  receipts.length = 0;
  await assert.rejects(assembleClaimedCandidate({ ...assemblyInput, reader: collector }),
    (error: unknown) => error instanceof Error && error.message === 'evidence_denied');
  // GREEN: the claimed reader. The candidate is the fenced head's revision + 1, the attempt's plan, authored by the worker,
  // citing the direct input and the snapshot file; a restart builds the same bytes.
  const assembled = await assembleClaimedCandidate({ ...assemblyInput, reader: synthesisReader });
  assert.equal(assembled.kind, 'assembled', JSON.stringify(assembled));
  if (assembled.kind !== 'assembled') throw new Error('unreachable');
  const claimedCandidate = assembled.candidate;
  assert.equal(claimedCandidate.plan.revision, assemblyFacts.head.revision + 1);
  assert.deepEqual(claimedCandidate.plan.path, assemblyPath);
  assert.deepEqual(claimedCandidate.plan.requestedBy, worker.principal.subject);
  assert.deepEqual(claimedCandidate.plan.planning.provenance.map(item => item.kind).sort(), ['file', 'input']);
  const reassembled = await assembleClaimedCandidate({ ...assemblyInput, reader: synthesisReader });
  assert.ok(reassembled.kind === 'assembled' && reassembled.candidate.canonicalBytes === claimedCandidate.canonicalBytes);
  // The exact critique requests the handoff seals: the signed minimum profile (standard) is met by this medium-floor
  // route's dependencies review, four slots, over the evidenceId-sorted export under the challenger slot.
  const critique = claimedCritique({ candidate: claimedCandidate, authority: assembled.authority, claims: assemblyFacts.claims,
    owner: assemblyFacts.owner, settlement: settledSynthesis.usage });
  const built = await claimedCritiqueRequests(worker, live.goal, reader, critique, assemblyFacts.claims,
    new AbortController().signal);
  assert.equal(built.kind, 'ready');
  assert.ok(built.kind === 'ready');
  assert.deepEqual(built.requests.map(request => [request.profile, request.slot]),
    ['ba', 'architecture', 'qa', 'security'].map(slot => ['dependencies', slot]));
  assert.deepEqual(assemblyDenials, []);
  // TGP-P1b I4 (tgp1b-i3a-decisions.md ruling 4): the publish review reads on the caller's own transaction, as the
  // worker's publish runs it (purpose planning, the shared recovery lock): a citation read of the candidate's evidence
  // equals the export manifest; an equal but distinct context, or no transaction, is refused.
  const reviewPorts = { binding: () => binding, open: snapshotOnly };
  const reviewEvidence = (context: TenantContext, onTransaction = true) => workerBroker.transactions.run(worker,
    { purpose: 'planning', action: 'read', recoveryShared: true }, async sql => {
      const reviewed = await resolveClaimedPlanBindings(sql, worker, assemblyPath, reviewPorts);
      assert.ok(reviewed);
      return reviewed.review.readEvidence(context, assemblyPath, [live.turn.input, ...live.turn.evidence], new AbortController().signal,
        'citation', onTransaction ? sql : undefined);
    });
  assert.equal((await reviewEvidence(worker)).manifestDigest, canonicalDigest(exportedManifest));
  await assert.rejects(reviewEvidence({ ...worker }), (error: unknown) => error instanceof Error && error.message === 'claimed_evidence_binding');
  await assert.rejects(reviewEvidence(worker, false),
    (error: unknown) => error instanceof Error && error.message === 'claimed_review_transaction_required');
  // Assembly and request building wrote nothing: no turn, start, handoff or usage row.
  assert.deepEqual(await writes(), writesBefore);

  // The sealed handoff carrying exactly these critique requests, recorded by the worker through the 0125 writer (the
  // planner turn was authored by the start cases). Its candidate revision is the fenced create head's + 1.
  // The fourth slot is the fresh pending start the revoked authorization refuses (tgp1b-revoke-cas-design.md, CAS first).
  const requests = ['lost-ack', 'held', 'answered', 'revoked'].map(tag => sha256(`tgp-critique-request-${tag}`));
  const headRevision = z.coerce.number().parse((await one('SELECT revision FROM v2.goal_heads WHERE scope_id = $1 AND goal_id = $2',
    [scope, live.goal.goalId]))?.revision);
  const candidate = { revision: headRevision + 1, path: { scope: live.goal.scope, goalId: live.goal.goalId, planId: live.claimRef.planId } };
  const recordHandoff = (revisionValue: number, requestList: string[], body: object = { ...candidate, revision: revisionValue },
    hash = canonicalDigest(body)) => workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' },
    async sql => (await sql.query('SELECT v2.record_telegram_planning_handoff($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb) AS h',
      [live.claimRef.attemptId, live.claimRef.planId, live.claimRef.grantId, live.claimRef.grantSetDigest, revisionValue,
        hash, JSON.stringify(body), JSON.stringify(requestList.map(requestDigest => ({ requestDigest })))])).rows[0]?.h);
  // Row 5, slot after blocked: with the attempt's export grant expired, the handoff parks and writes nothing.
  const exportGrant = await input.planning.grantOf({ attemptId: live.receipt.attemptId }, 'caller_evidence_export');
  assert.ok(exportGrant?.expiresAt);
  const setExportExpiry = async (expression: string) => {
    for (const table of ['grants', 'telegram_planning_attempt_grants']) {
      await superuser(`UPDATE v2.${table} SET expires_at = ${expression} WHERE scope_id = $1 AND grant_id = $2`, [scope, exportGrant.grantId]);
    }
  };
  await setExportExpiry("issued_at + interval '1 millisecond'");
  assert.equal(await recordHandoff(headRevision + 1, requests), 'grant_expired');
  await setExportExpiry(`'${exportGrant.expiresAt}'::timestamptz`);
  assert.equal(await one('SELECT count(*)::int AS n FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id = $2',
    [scope, live.receipt.attemptId]).then(row => row?.n), 0);
  await assert.rejects(recordHandoff(headRevision + 2, requests), (error: unknown) => sqlState(error) === '22023');
  // F-03: a digest that is not the canonical digest of the bytes sent, or another scope under the same Goal and plan
  // IDs, is refused before anything is sealed, so the corrected call below still records.
  await assert.rejects(recordHandoff(headRevision + 1, requests, candidate, 'e'.repeat(64)), (error: unknown) => sqlState(error) === '22023');
  await assert.rejects(recordHandoff(headRevision + 1, requests,
    { ...candidate, path: { ...candidate.path, scope: { ...live.goal.scope, productId: 'tgp-foreign-product' } } }),
    (error: unknown) => sqlState(error) === '22023');
  assert.equal(candidate.revision, 2);
  await assert.rejects(recordHandoff(candidate.revision, requests, { ...candidate, revision: '2' }),
    (error: unknown) => sqlState(error) === '22023');
  assert.equal(await one('SELECT count(*)::int AS n FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id = $2',
    [scope, live.receipt.attemptId]).then(row => row?.n), 0);
  assert.deepEqual(await recordHandoff(headRevision + 1, requests), { candidateRevision: headRevision + 1, candidateDigest: canonicalDigest(candidate) });
  assert.deepEqual(await recordHandoff(headRevision + 1, requests), { candidateRevision: headRevision + 1, candidateDigest: canonicalDigest(candidate) });
  await assert.rejects(recordHandoff(headRevision + 1, requests.slice(0, 1)), (error: unknown) => sqlState(error) === '23505');
  const turns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const facts = await turns.facts(live.claimRef);
  assert.ok(facts);
  // Step 4 publish binding (0126): Commands looks the attempt up by plan ID alone and admits a publish of it only with
  // the bound command ID, request hash and expectedRevision, the sealed candidate's digest and a live attempt fence.
  const publishGate = (commandId: string, requestHash: string, expected: number, planHash: string) =>
    workerBroker.transactions.run(worker, { purpose: 'planning', action: 'read' }, async sql =>
      (await sql.query('SELECT v2.telegram_planning_publish_gate($1,$2,$3,$4,$5) AS g',
        [live.claimRef.planId, commandId, requestHash, expected, planHash])).rows[0]?.g);
  const publishHash = sha256('tgp-publish-command');
  assert.equal(await publishGate('tgp-publish-1', publishHash, headRevision, canonicalDigest(candidate)), 'publish_unbound');
  await assert.rejects(turns.bindPublish(live.claimRef, { commandId: 'tgp-publish-1', requestHash: publishHash, expectedRevision: headRevision + 1 }),
    (error: unknown) => sqlState(error) === '22023');
  // I3b gates (0126, tgp1b-i3a-decisions.md 5), in the bind's own transaction: nothing binds before every sealed request has
  // an attested verdict for exactly this candidate and the candidate is the Goal's latest critique draft. PlanCritic's
  // attestation of real critic readbacks is the fresh attempt's case; here the superuser seeds the ledger rows of this
  // synthetic candidate to isolate the definer's gates. Every refusal leaves the binding columns NULL.
  const bindExact = () => turns.bindPublish(live.claimRef, { commandId: 'tgp-publish-1', requestHash: publishHash, expectedRevision: headRevision });
  const commandBound = async () => (await one('SELECT command_id FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id = $2',
    [scope, live.receipt.attemptId]))?.command_id ?? null;
  const parkedOn = async (code: string) => {
    assert.deepEqual(await bindExact(), { kind: 'parked', code });
    assert.equal(await commandBound(), null);
  };
  const candidateDigest = canonicalDigest(candidate);
  const slots = ['ba', 'architecture', 'qa', 'security'];
  const seedVerdict = (index: number, attested = true, planHash = candidateDigest) => superuser(`INSERT INTO v2.plan_critique_entries
    (scope_id, goal_id, plan_id, plan_digest, entry_id, body, attested) VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scope, live.goal.goalId,
    live.claimRef.planId, planHash, slots[index], { kind: 'verdict', slot: slots[index], requestDigest: requests[index],
      sessionId: `tgp-seed-session-${index}-${String(attested)}-${planHash.slice(0, 8)}`,
      invocationId: `tgp-seed-invocation-${index}-${String(attested)}-${planHash.slice(0, 8)}` }, attested]);
  const seedDraft = (body: object) => superuser(`INSERT INTO v2.plan_critique_drafts
    (scope_id, goal_id, plan_id, plan_digest, body, canonical_bytes) VALUES ($1,$2,$3,$4,$5,$6)`,
  [scope, live.goal.goalId, live.claimRef.planId, canonicalDigest(body), body, canonicalize(1, body)]);
  await parkedOn('critique_unattested');
  for (const index of [0, 1, 2]) assert.equal(await seedVerdict(index), 1);
  await parkedOn('critique_unattested');
  assert.equal(await seedVerdict(3, false), 1);
  await parkedOn('critique_unattested');
  assert.equal(await seedVerdict(3, true, 'd'.repeat(64)), 1);
  await parkedOn('critique_unattested');
  assert.equal(await seedVerdict(3), 1);
  await parkedOn('critique_predecessor_required');
  const newer = { ...candidate, newer: true };
  assert.equal(await seedDraft(candidate), 1);
  assert.equal(await seedDraft(newer), 1);
  await parkedOn('critique_predecessor_required');
  assert.equal(await superuser('DELETE FROM v2.plan_critique_drafts WHERE scope_id = $1 AND plan_digest = $2', [scope, canonicalDigest(newer)]), 1);
  const bound = { kind: 'bound', commandId: 'tgp-publish-1', expectedRevision: headRevision };
  assert.deepEqual(await turns.bindPublish(live.claimRef, { commandId: 'tgp-publish-1', requestHash: publishHash, expectedRevision: headRevision }), bound);
  assert.deepEqual(await turns.bindPublish(live.claimRef, { commandId: 'tgp-publish-1', requestHash: publishHash, expectedRevision: headRevision }), bound);
  await assert.rejects(turns.bindPublish(live.claimRef, { commandId: 'tgp-publish-1', requestHash: sha256('other'), expectedRevision: headRevision }),
    (error: unknown) => sqlState(error) === '23505');
  assert.equal(await publishGate('tgp-publish-1', publishHash, headRevision, canonicalDigest(candidate)), 'live');
  for (const [commandId, requestHash, expected, planHash] of [['tgp-publish-2', publishHash, headRevision, canonicalDigest(candidate)],
    ['tgp-publish-1', sha256('other'), headRevision, canonicalDigest(candidate)], ['tgp-publish-1', publishHash, headRevision + 1, canonicalDigest(candidate)],
    ['tgp-publish-1', publishHash, headRevision, 'd'.repeat(64)]] as const) {
    assert.equal(await publishGate(commandId, requestHash, expected, planHash), 'publish_binding_mismatch');
  }
  await setExportExpiry("issued_at + interval '1 millisecond'");
  assert.equal(await publishGate('tgp-publish-1', publishHash, headRevision, canonicalDigest(candidate)), 'grant_expired');
  await setExportExpiry(`'${exportGrant.expiresAt}'::timestamptz`);
  // Slice B §2 (tgp1b-sliceb-design.md): one live resolver before a plan row exists, on each caller's own transaction
  // (assembly and critic handoff under `reason`, Commands under `planning`). Equal bindings through every path; the
  // three digests are the versioned formulas over authoritative rows.
  const planPath = { ...live.goal, planId: live.claimRef.planId };
  const resolverPorts = { binding: () => binding, open: () => Promise.reject(new Error('claimed_review_open_unused')) };
  const resolveAs = (purpose: 'reason' | 'planning', path = planPath) => workerBroker.transactions.run(worker, { purpose, action: 'read' },
    sql => resolveClaimedPlanBindings(sql, worker, path, resolverPorts));
  const digestsOf = (value: Awaited<ReturnType<typeof resolveAs>>) => value && { effectiveConfigDigest: value.effectiveConfigDigest,
    grantSnapshotDigest: value.grantSnapshotDigest, budgetPolicyDigest: value.budgetPolicyDigest };
  const resolved = await resolveAs('reason');
  assert.ok(resolved);
  assert.deepEqual(digestsOf(await resolveAs('planning')), digestsOf(resolved));
  assert.equal(resolved.grantSnapshotDigest, live.claimRef.grantSetDigest);
  const windowRow = await one(`SELECT starts_at, ends_at, max_calls, openrouter_cap_micros FROM v2.reasoning_windows
    WHERE scope_id = $1 AND window_id = $2`, [scope, windowId]);
  assert.ok(windowRow);
  assert.equal(resolved.budgetPolicyDigest, canonicalDigest(['tgp-budget-v1', scope, environmentId, binding.route.routeId, windowId,
    claims.budget.billingAccountId, claims.budget.costCenterId, 'g3', new Date(windowRow.starts_at as string).toISOString(),
    new Date(windowRow.ends_at as string).toISOString(), windowRow.max_calls, claims.budget.capMicros, windowRow.openrouter_cap_micros]));
  const manifestDigest = (await one(`SELECT manifest_digest FROM v2.telegram_planning_attempts WHERE scope_id = $1 AND attempt_id = $2`,
    [scope, live.receipt.attemptId]))?.manifest_digest;
  assert.equal(resolved.effectiveConfigDigest, canonicalDigest(['tgp-config-v1', manifestDigest, claims.routeDigest, claimedRuntimeDigestVersion,
    modelIdentity(claims.models.planner), modelIdentity(claims.models.critic), claims.providerGrantPolicy.launchers.synthesis,
    claims.providerGrantPolicy.launchers.challenger, claims.skillDigests]));
  assert.deepEqual(resolved.review.requirements, claims.requirements);
  assert.deepEqual(resolved.review.ownerQuestions, []);
  // Not a claimed plan ID: the generic authority applies. A claimed plan ID with no attempt of this worker denies.
  assert.equal(await resolveAs('planning', { ...planPath, planId: 'plan-generic' }), undefined);
  await assert.rejects(resolveAs('planning', { ...planPath, planId: 'tgp-plan-' + '0'.repeat(64) }), denied('claimed_plan_attempt_missing'));
  await assert.rejects(resolveAs('planning', { ...planPath, goalId: 'tg-' + '0'.repeat(64) }), denied('claimed_plan_attempt_missing'));
  // A grant epoch moved (expired export grant): the fence denies, never a stale digest.
  await setExportExpiry("issued_at + interval '1 millisecond'");
  await assert.rejects(resolveAs('planning'), denied('planning_grant_expired'));
  await setExportExpiry(`'${exportGrant.expiresAt}'::timestamptz`);
  // A window policy field changed: a different budget digest (Commands then refuses stale_plan_binding); restored, equal.
  await superuser('UPDATE v2.reasoning_windows SET max_calls = max_calls - 1 WHERE scope_id = $1 AND window_id = $2', [scope, windowId]);
  assert.notEqual((await resolveAs('planning'))?.budgetPolicyDigest, resolved.budgetPolicyDigest);
  await superuser('UPDATE v2.reasoning_windows SET max_calls = max_calls + 1 WHERE scope_id = $1 AND window_id = $2', [scope, windowId]);
  assert.deepEqual(digestsOf(await resolveAs('planning')), digestsOf(resolved));
  // A pinned launcher no longer registered and enabled: no facts, denied.
  const launcher = claims.providerGrantPolicy.launchers.challenger;
  await superuser('UPDATE v2.tool_enablement SET enabled = false WHERE scope_id = $1 AND manifest_id = $2 AND manifest_version = $3',
    [scope, launcher.manifestId, launcher.manifestVersion]);
  await assert.rejects(resolveAs('planning'), (error: unknown) => error instanceof Error
    && /claimed_plan_binding_unavailable|planning_manifest_launchers|planning_manifest_mismatch/u.test(error.message));
  await superuser('UPDATE v2.tool_enablement SET enabled = true WHERE scope_id = $1 AND manifest_id = $2 AND manifest_version = $3',
    [scope, launcher.manifestId, launcher.manifestVersion]);
  assert.deepEqual(digestsOf(await resolveAs('planning')), digestsOf(resolved));
  const critics = requests.map(requestDigest => buildClaimedTurn({ receipt: live.receipt, claims, facts, slot: `critique-${requestDigest}`,
    requestDigest, route: productionCriticRoute }));
  for (const critic of critics) {
    assert.equal(critic.invocation.route, 'claude_cli');
    assert.equal((await turns.prepare(critic)).kind, 'prepared');
  }
  const [lostTurn, heldTurn, answeredTurn, revokedTurn] = critics as [ClaimedTurn, ClaimedTurn, ClaimedTurn, ClaimedTurn];
  const invocations = critics.map(critic => critic.invocation.invocationId);

  // One call debit each, 0 OpenRouter micros, on the route's G3 window.
  const window = async () => z.object({ calls: z.int(), micros: z.coerce.number() }).parse(await one(
    'SELECT calls, reserved_micros AS micros FROM v2.reasoning_windows WHERE scope_id = $1 AND window_id = $2', [scope, windowId]));
  const before = await window();
  const startInput = (turn: ClaimedTurn): ClaimedStart => ({ broker: workerBroker.transactions, policy: input.policy, context: worker,
    planning: input.planning, turn, turnDigest: canonicalDigest(turn), route: productionCriticRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS,
    signal: new AbortController().signal });
  const lostStart = await startClaimedPlanningTurn(startInput(lostTurn));
  const heldStart = await startClaimedPlanningTurn(startInput(heldTurn));
  assert.deepEqual(await window(), { calls: before.calls + 2, micros: before.micros });
  assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT micros::text FROM v2.g3_reservations
    WHERE scope_id = $1 AND invocation_id = ANY($2)`, [scope, invocations.slice(0, 2)]))).rows, [{ micros: '0' }, { micros: '0' }]);

  // Nobody but the supervisor reaches the CLI entry or its facts.
  const session = randomUUID();
  const evidence = JSON.stringify({ evidenceId: session, revision: 1, digest: 'f'.repeat(64) });
  for (const statement of [
    `SELECT v2.dispatch_claimed_cli_turn('${lostTurn.turnId}', '${lostStart.leaseId}', '${lostTurn.tool.manifestId}', '${session}')`,
    `SELECT v2.record_telegram_planning_cli_launch('${lostTurn.turnId}', '${session}')`,
    `SELECT v2.record_telegram_planning_cli_receipt('${lostTurn.turnId}', '${session}', '${'0'.repeat(64)}', '{}'::jsonb)`,
    `SELECT v2.record_telegram_planning_cli_observation('${lostTurn.turnId}', '${session}', '{}'::jsonb, '{}'::jsonb)`,
    `SELECT v2.telegram_planning_critic_observation('${lostTurn.turnId}')`,
    `SELECT v2.record_telegram_planning_session_end('${lostTurn.turnId}', 'p', '${session}', '${evidence}'::jsonb)`,
    'SELECT v2.open_claimed_cli_sessions()',
    `SELECT v2.claimed_dispatch_cas('${lostTurn.turnId}', '${lostStart.leaseId}', 'challenger', 'claude_cli')`,
    'SELECT v2.lock_claimed_dispatch_gate()',
    'SELECT count(*) FROM v2.telegram_planning_cli_sessions']) {
    await assert.rejects(asWorker(statement), (error: unknown) => sqlState(error) === '42501', statement);
    for (const role of ['v2_planner_adapter', 'v2_planner_verifier'] as const) {
      await assert.rejects(asRole(role, statement), (error: unknown) => sqlState(error) === '42501', `${role}: ${statement}`);
    }
  }
  // The adapter's own entry never dispatches a CLI turn: its class refuses it, and its definer returns no winner.
  await assert.rejects(new ClaimedPlannerDispatch(admin, environmentId, () => Promise.reject(new Error('posted')))
    .dispatch(lostTurn, lostStart.leaseId, 'Critique'), denied('claimed_turn_binding'));
  assert.equal((await asRole('v2_planner_adapter', 'SELECT v2.dispatch_claimed_turn($1,$2) AS d', [lostTurn.turnId, lostStart.leaseId]))?.d, null);
  // 0133: the supervisor's old receipt writer is closed (a receipt without its sealed envelope cannot commit).
  await assert.rejects(asRole('v2_planner_supervisor', `SELECT v2.record_telegram_planning_cli_receipt($1,$2,$3,'{}'::jsonb)`,
    [lostTurn.turnId, session, '0'.repeat(64)]), (error: unknown) => sqlState(error) === '42501');
  // The supervisor's entry refuses another launcher pin and binds nothing.
  assert.equal((await asRole('v2_planner_supervisor', 'SELECT v2.dispatch_claimed_cli_turn($1,$2,$3,$4) AS d',
    [lostTurn.turnId, lostStart.leaseId, live.turn.tool.manifestId, session]))?.d, null);

  // The supervisor behind its mTLS socket, with its exit records on disk. Its spawn reports the bound session and the
  // pinned model, as the Claude CLI does for `--session-id`; it holds until released.
  const directory = mkdtempSync(join(tmpdir(), 'cli-supervisor-'));
  const certs = brokerFixtureCertificates(directory);
  const path = join(directory, 'rpc.sock');
  const journal = await fileCliJournal(join(directory, 'exits'));
  const sessions: string[] = [];
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  const output = { findings: [{ severity: 'minor', note: 'Kiểm tra lại thời gian di chuyển' }] };
  const spawn = async ({ sessionId }: { sessionId: string }) => {
    sessions.push(sessionId);
    await held;
    return { receipt: { raw: { source: 'claude_result' as const, eventId: sessionId, usage: { input_tokens: 4, output_tokens: 2 } },
      served: lostTurn.invocation.requested, servedSource: 'provider_reported' as const, providerRequestId: null, completedTurn: true as const },
    output };
  };
  // TEST DOUBLE ONLY: the seal/open port's test box (the libsodium codec lands with its dependency).
  const sealers = [testCritiqueObservationSealer(critiqueObservationTestRing(), 'critique-observation-test-v1', environmentId, claims.scope)];
  const supervisor = new ClaimedCliDispatch(admin, environmentId, lostTurn.tool.manifestId, spawn, journal, sealers);
  const runs: Promise<unknown>[] = [];
  const server = await listenPlannerAdapter({ ...certs.trust, ...certs.broker, workerUri: 'urn:gogo:worker', path }, {
    dispatch: (turn: ClaimedTurn, leaseId: string, prompt: string) => {
      const run = supervisor.dispatch(turn, leaseId, prompt);
      runs.push(run.catch(() => undefined));
      return run;
    } });
  try {
    const client = createPlannerDispatchClient({ ...certs.trust, ...certs.worker, adapterUri: 'urn:gogo:broker', path });
    // tgp1b-revoke-cas-design.md, CLI challenger, revoke first (v2_provision revoke, v2_planner_supervisor CAS): the revoke
    // is paused after its update, before commit; the supervisor's dispatch blocks on it, then refuses. No session is bound,
    // nothing launches, the start stays pending.
    const cliSessions = async (turn: ClaimedTurn) => z.coerce.number().parse((await one(`SELECT count(*) AS n
      FROM v2.telegram_planning_cli_sessions WHERE scope_id = $1 AND turn_id = $2`, [scope, turn.turnId]))?.n);
    const startState = async (turn: ClaimedTurn) => (await one(`SELECT dispatch_state FROM v2.telegram_planning_starts
      WHERE scope_id = $1 AND turn_id = $2`, [scope, turn.turnId]))?.dispatch_state;
    // Every racer runs on `race`; the one-connection `admin` pool only observes.
    const { race } = input;
    assert.ok(race, 'the revoke-vs-dispatch races need their own pool');
    const raceSupervisor = new ClaimedCliDispatch(race, environmentId, lostTurn.tool.manifestId, spawn, journal, sealers);
    const revokeHeld = holdInTransaction('CLI revoke-first');
    const revoking = pending(revokeTelegramPlanningDirectInput(race, binding, 'direct-input-1', revokeHeld.hook));
    const revokePid = await holderPid(revokeHeld, [revoking]);
    const blockedCli = pending(raceSupervisor.dispatch(lostTurn, lostStart.leaseId, 'Critique'));
    assert.equal((await blockedBy(admin, revokeHeld, revokePid, [revoking, blockedCli], 'CLI dispatch waits on revoke')).length, 1);
    revokeHeld.release();
    assert.equal(await revoking, true);
    assert.deepEqual(await blockedCli, { kind: 'refused' });
    assert.deepEqual([sessions.length, await cliSessions(lostTurn), await startState(lostTurn)], [0, 0, 'pending']);
    assert.equal(await superuser(`UPDATE v2.telegram_planning_input_authorizations SET revoked_at = NULL
      WHERE (environment_id, route_id, authorization_id) = ($1,$2,$3)`, authorization), 1);
    // Two concurrent IPC requests for one start: one is refused at once, the other's CLI session runs.
    const calls = [0, 1].map(index => {
      const abort = new AbortController();
      return { abort, reply: client(lostTurn, lostStart.leaseId, 'Critique', abort.signal)
        .then((value: ClaimedDispatchOutcome) => ({ index, value }), (error: unknown) => ({ index, error })) };
    });
    const refused = await Promise.race(calls.map(call => call.reply));
    assert.deepEqual('value' in refused ? refused.value : refused.error, { kind: 'refused' });
    for (let waited = 0; sessions.length === 0 && waited < 10_000; waited += 20) await delay(20);
    assert.equal(sessions.length, 1);
    // The winner's ACK is lost: the worker's connection goes away while the session runs; the run is not cancelled.
    const winner = calls[1 - refused.index]!;
    winner.abort.abort();
    assert.ok('error' in await winner.reply);
    const observationKey = randomBytes(32);
    const store = (turn: ClaimedTurn) => new ClaimedPlanningStore(workerBroker.transactions, worker, turn,
      new ArtifactEncryption(() => Promise.resolve(observationKey)), 'claimed-observation-key',
      new ClaimedReceiptVerifier(admin, environmentId, () => Promise.resolve({ kind: 'missing' })));
    const lostReceipt = { raw: { source: 'claude_result' as const, eventId: sessions[0]!, usage: { input_tokens: 4, output_tokens: 2 } },
      served: lostTurn.invocation.requested, servedSource: 'provider_reported' as const, providerRequestId: null, completedTurn: true as const };
    // The session has launched but its receipt cannot commit until release. 0133: the worker never writes a critic
    // observation, whatever its digest.
    for (const observed of [{ output: { findings: [] }, receipt: lostReceipt }, { output, receipt: lostReceipt }]) {
      await assert.rejects(store(lostTurn).observe(observed), (error: unknown) => sqlState(error) === '42501'
        && error instanceof Error && error.message === 'telegram_planning_observation_supervisor_only');
    }
    assert.equal((await one('SELECT observation IS NULL AS empty FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = $2',
      [scope, lostTurn.turnId]))?.empty, true);
    release();
    await Promise.all(runs);
    // A replay after the lost ACK: no session, no spawn.
    assert.deepEqual(await client(lostTurn, lostStart.leaseId, 'Critique', AbortSignal.timeout(30_000)), { kind: 'refused' });
    assert.equal(sessions.length, 1);
    assert.deepEqual(await journal.list(), []);
    const bound = z.object({ session_id: z.string(), lease_id: z.string(), launched: z.boolean() }).parse(await one(`SELECT session_id,
      lease_id, launched_at IS NOT NULL AS launched FROM v2.telegram_planning_cli_sessions WHERE scope_id = $1 AND turn_id = $2`,
    [scope, lostTurn.turnId]));
    assert.deepEqual(bound, { session_id: sessions[0], lease_id: lostStart.leaseId, launched: true });
    const stop = z.object({ proof_id: z.string(), session_id: z.string() }).parse(await one(`SELECT proof_id, session_id
      FROM v2.telegram_planning_stop_proofs WHERE scope_id = $1 AND turn_id = $2 AND superseded_by IS NULL`, [scope, lostTurn.turnId]));
    assert.equal(stop.session_id, sessions[0]);
    // A late launch of the ended session is refused.
    assert.equal((await asRole('v2_planner_supervisor', 'SELECT v2.record_telegram_planning_cli_launch($1,$2) AS ok',
      [lostTurn.turnId, sessions[0]]))?.ok, false);
    // F-03: the API-only writers refuse a CLI turn: the adapter's bind of a provider request ID.
    await assert.rejects(new ClaimedProviderRequests(admin, environmentId).bind(lostTurn, lostStart.leaseId, 'gen-cli-forged'),
      denied('claimed_planning_provider_request_unbound'));

    // The held turn: launched, then its exit record could not be written (the disk refused it). Ambiguous.
    // tgp1b-revoke-cas-design.md, CLI challenger, CAS first: its winning CAS is paused after its update, before commit; the
    // revoke waits on it. The CAS commits and exactly one session launches, though the revoke commits before the launch;
    // a replay launches nothing; a fresh pending critic start under the revoked authorization refuses.
    const failingJournal: CliJournal = { ...journal, write: () => Promise.reject(new Error('journal_disk')) };
    const casHeld = holdInTransaction('CLI CAS-first');
    const heldRun = pending(new ClaimedCliDispatch(race, environmentId, heldTurn.tool.manifestId,
      ({ sessionId }) => spawn({ sessionId }), failingJournal, sealers, randomUUID, () => undefined, { afterCas: casHeld.hook })
      .dispatch(heldTurn, heldStart.leaseId, 'Critique'));
    const casPid = await holderPid(casHeld, [heldRun]);
    const revokeAfter = pending(revokeTelegramPlanningDirectInput(race, binding, 'direct-input-1'));
    assert.equal((await blockedBy(admin, casHeld, casPid, [heldRun, revokeAfter], 'revoke waits on CLI CAS')).length, 1);
    casHeld.release();
    await assert.rejects(heldRun, /journal_disk/u);
    assert.equal(await revokeAfter, true);
    assert.equal(sessions.length, 2);
    assert.deepEqual(await supervisor.dispatch(heldTurn, heldStart.leaseId, 'Critique'), { kind: 'refused' });
    // Its own slot: a refused pending start stays pending while its lease runs and then settles absent, so the answered
    // turn below is never used for this (its settle-before-start would find it in progress).
    const revokedStart = await startClaimedPlanningTurn(startInput(revokedTurn));
    assert.deepEqual(await supervisor.dispatch(revokedTurn, revokedStart.leaseId, 'Critique'), { kind: 'refused' });
    assert.deepEqual([sessions.length, await cliSessions(heldTurn), await cliSessions(revokedTurn), await startState(revokedTurn)],
      [2, 1, 0, 'pending']);
    assert.equal(await superuser(`UPDATE v2.telegram_planning_input_authorizations SET revoked_at = NULL
      WHERE (environment_id, route_id, authorization_id) = ($1,$2,$3)`, authorization), 1);

    // 0133: the supervisor committed its sealed envelope with the receipt, in one transaction: the envelope's digest is the
    // canonical observation digest the receipt binds. The worker cannot write it again, not even the stored envelope itself.
    const committed = z.object({ observation: z.strictObject({ version: z.literal(1), keyId: z.string(), digest: z.string(), ciphertext: z.string() }),
      envelope_digest: z.string() }).parse(await one(`SELECT st.observation, r.envelope_digest FROM v2.telegram_planning_starts st
      JOIN v2.telegram_planning_receipts r ON (r.scope_id, r.turn_id) = (st.scope_id, st.turn_id) WHERE st.scope_id = $1 AND st.turn_id = $2`,
    [scope, lostTurn.turnId]));
    assert.equal(committed.observation.digest, committed.envelope_digest);
    assert.equal(committed.envelope_digest, cliObservation(lostReceipt, output).envelope);
    assert.equal(Buffer.from(committed.observation.ciphertext, 'base64').toString('utf8').includes('Kiểm tra'), false);
    for (const observed of [{ output: { findings: [] }, receipt: lostReceipt }, { output, receipt: lostReceipt }]) {
      await assert.rejects(store(lostTurn).observe(observed), (error: unknown) => sqlState(error) === '42501');
    }
    await assert.rejects(workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, sql => sql.query(
      'SELECT v2.record_telegram_planning_observation($1,$2::jsonb)', [lostTurn.turnId, JSON.stringify(committed.observation)])),
    (error: unknown) => sqlState(error) === '42501');
    // The worker's readback projects the envelope's digest only.
    const projected = await workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, async sql =>
      (await sql.query('SELECT v2.claimed_turn_state($1) AS s', [lostTurn.turnId])).rows[0]?.s as { observation: unknown; receipt: boolean });
    assert.deepEqual([projected.observation, projected.receipt], [{ digest: committed.envelope_digest }, true]);

    // Both leases end. The lost ACK's turn settles from the supervisor's receipt (no reconciler); other-session or generic
    // proofs are refused.
    assert.equal(await superuser(`UPDATE v2.telegram_planning_starts SET lease_expires_at = clock_timestamp()
      WHERE scope_id = $1 AND turn_id = ANY($2)`, [scope, [lostTurn.turnId, heldTurn.turnId]]), 2);
    const lostSettled = await store(lostTurn).settleCritic();
    assert.ok(lostSettled);
    assert.deepEqual([lostSettled.usage.outcome, lostSettled.observationDigest], ['succeeded', committed.envelope_digest]);
    assert.equal(canonicalDigest((await store(lostTurn).settleCritic())?.usage), canonicalDigest(lostSettled.usage));
    await assert.rejects(asRole('v2_planner_supervisor', 'SELECT v2.record_telegram_planning_session_end($1,$2,$3,$4::jsonb)',
      [lostTurn.turnId, 'tgp-proof-other-session', randomUUID(), evidence]), (error: unknown) => sqlState(error) === '22023');
    await assert.rejects(asRole('v2_planner_verifier', 'SELECT v2.record_telegram_planning_stop_proof($1,$2,$3,NULL,$4,$5::jsonb)',
      [lostTurn.turnId, 'tgp-proof-generic', lostTurn.tool.manifestId, 'session_ended', evidence]), (error: unknown) => sqlState(error) === '22023');
    // F-03: the verifier's recovery of a provider request ID refuses a CLI turn.
    assert.equal((await asRole('v2_planner_verifier', 'SELECT v2.recover_telegram_planning_provider_request($1,$2,$3,$4::jsonb) AS ok',
      [heldTurn.turnId, heldStart.leaseId, 'gen-cli-forged', JSON.stringify({ correlation: claimedDispatchCorrelation(heldTurn.invocation.invocationId,
        heldStart.leaseId), matches: 1, providerRequestId: 'gen-cli-forged',
        evidence: { evidenceId: 'gen-cli-forged', revision: 1, digest: 'e'.repeat(64) } })]))?.ok, false);

    // The reconciler poll: the held CLI start is alerted (route claude_cli); the observed one is neither queued nor alerted
    // (its envelope and receipt are committed). No OpenRouter lookup for either.
    const reconciler = new ClaimedReconciler(admin, environmentId);
    const queue = await reconciler.queue(live.goal.scope);
    assert.deepEqual(queue.filter(row => row.turnId === lostTurn.turnId || row.turnId === heldTurn.turnId), []);
    const lookups: string[] = [];
    const delivered: { turnId: string; route: string }[] = [];
    const poll = new ClaimedReconcilePoll(reconciler, [live.goal.scope], alert => { delivered.push(alert); return Promise.resolve(alert.alertId); },
      { correlation: query => { lookups.push(query.correlation); return Promise.resolve({ kind: 'none' }); },
        generation: requestId => { lookups.push(requestId); return Promise.resolve({ kind: 'missing' }); } }, () => undefined);
    await poll.tick();
    assert.deepEqual(delivered.filter(alert => [lostTurn.turnId, heldTurn.turnId].includes(alert.turnId))
      .map(alert => [alert.turnId, alert.route]), [[heldTurn.turnId, 'claude_cli']]);
    const cliCorrelations = [[lostTurn, lostStart], [heldTurn, heldStart]].map(([turn, started]) =>
      claimedDispatchCorrelation((turn as ClaimedTurn).invocation.invocationId, (started as { leaseId: string }).leaseId));
    assert.deepEqual(lookups.filter(entry => cliCorrelations.includes(entry)), []);
    const closed = async (turn: ClaimedTurn) => (await one(`SELECT reconciliation IS NOT NULL AS done FROM v2.telegram_planning_starts
      WHERE scope_id = $1 AND turn_id = $2`, [scope, turn.turnId]))?.done;
    assert.deepEqual([await closed(lostTurn), await closed(heldTurn)], [false, false]);
    assert.equal(stop.session_id, sessions[0]);

    // F-05: the supervisor's restart: the held session launched with no exit record is reported ambiguous and left held.
    const events: string[] = [];
    await new ClaimedCliDispatch(admin, environmentId, heldTurn.tool.manifestId, () => Promise.reject(new Error('respawned')), journal,
      sealers, randomUUID, event => events.push(`${event.code}:${event.turnId ?? ''}`)).recover([live.goal.scope]);
    assert.deepEqual(events, [`claimed_cli_session_ambiguous:${heldTurn.turnId}`]);
    assert.equal(await reconciler.reconcile(heldTurn, 'tgp-proof-missing'), 'unproven');
    assert.equal(sessions.length, 2);

    // The observed turn through runClaimedCritic: start, IPC dispatch (status and IDs only), settlement from the
    // supervisor's receipt by the envelope digest; a replay settles from storage without dispatching.
    let dispatched = 0;
    const ports = { start: startClaimedPlanningTurn, store: store(answeredTurn),
      dispatch: (turn: ClaimedTurn, leaseId: string, prompt: string, signal: AbortSignal) => { dispatched += 1; return client(turn, leaseId, prompt, signal); } };
    const critique = await runClaimedCritic(startInput(answeredTurn), ports, 'Critique');
    assert.equal(critique.kind, 'observed');
    assert.ok(critique.kind === 'observed' && critique.usage.outcome === 'succeeded' && critique.usage.providerRequestId === null);
    assert.deepEqual(await runClaimedCritic(startInput(answeredTurn), ports, 'Critique'), critique);
    assert.deepEqual([dispatched, sessions.length], [1, 3]);
    // F-03: once observed, the verifier's generic receipt writer still refuses the CLI turn, even with a provider row present.
    const answeredReceipt = await one('SELECT envelope_digest, settlement FROM v2.telegram_planning_receipts WHERE scope_id = $1 AND turn_id = $2',
      [scope, answeredTurn.turnId]);
    assert.equal(await superuser(`INSERT INTO v2.telegram_planning_provider_requests (scope_id, turn_id, invocation_id, lease_id, provider_request_id)
      SELECT scope_id, turn_id, invocation_id, lease_id, 'gen-cli-forged' FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = $2`,
    [scope, answeredTurn.turnId]), 1);
    assert.equal((await asRole('v2_planner_verifier', 'SELECT v2.record_telegram_planning_receipt($1,$2,$3::jsonb) AS ok',
      [answeredTurn.turnId, answeredReceipt?.envelope_digest, JSON.stringify(answeredReceipt?.settlement)]))?.ok, false);
    assert.equal(await superuser('DELETE FROM v2.telegram_planning_provider_requests WHERE scope_id = $1 AND turn_id = $2',
      [scope, answeredTurn.turnId]), 1);

    assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT invocation_id, count(*)::int AS n FROM v2.usage_ledger
      WHERE scope_id = $1 AND invocation_id = ANY($2) AND kind = 'settlement' GROUP BY invocation_id ORDER BY invocation_id`,
    [scope, invocations]))).rows, [lostTurn, answeredTurn].map(turn => turn.invocation.invocationId).sort()
      .map(invocation_id => ({ invocation_id, n: 1 })));
    // Four critic starts, one window call each (the revoked slot's start stays pending, never dispatched).
    assert.deepEqual(await window(), { calls: before.calls + 4, micros: before.micros });
    // Four critic starts consumed window calls and two settled: the candidate's bindings are unchanged.
    assert.deepEqual(digestsOf(await resolveAs('planning')), digestsOf(resolved));
  } finally {
    release();
    await Promise.all(runs);
    await server.close();
    rmSync(directory, { recursive: true, force: true });
  }
}
