// #575 TGP-P2a (F-06): the critique attestation matrix on PostgreSQL with the REAL gate (`critiqueAttestationGate`) and
// the REAL verifier (`CritiqueVerifier`), never `inProcessTelegramCritique`. One container per process, shared by the
// cases; each case seeds its own Goal, open Telegram ticket, verifier member, grants and pin, so no case depends on
// another's state. Rows are seeded as the bootstrap superuser; every read and write under test runs through the
// production entries (v2_app sessions bound by ConnectionBroker, the provision login for enroll/revoke).
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { critiqueAttestationDigest } from '../../src/contracts/critique-attestation.ts';
import type { SignedCritiqueAttestation } from '../../src/contracts/critique-attestation.ts';
import { issuerProof } from '../../src/contracts/delegation-envelope.ts';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath, Subject } from '../../src/contracts/scope.ts';
import { Commands, checkPlanReview, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { critiqueAttestationGate, enrollCritiqueVerifierPin, revokeCritiqueVerifierPin, spkiDigest } from '../../src/persistence/critique-attestation.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { postgresPool, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { CritiqueVerifier } from '../../src/planning/critique-verifier.ts';
import type { CritiqueVerifierConfig } from '../../src/planning/critique-verifier.ts';
import { planCritiqueChecks } from '../../src/planning/critique-ledger.ts';
import type { PlanReviewAuthority } from '../../src/planning/critique-ledger.ts';
import { ReviewTicket } from '../../src/planning/owner-review.ts';
import { epoch, gogo, grantAuthority, hash, organization, owner, ownerCapability, planAuthority, planningMetadata, reviewer, workspace } from '../contracts/fixtures.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { bootstrap, fixtureBroker, fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity, startPostgres,
  storeGrant } from './pg-fixture.ts';

const environmentId = fixtureDeployment.environmentId;
const journal = { head: () => Promise.resolve(genesis) };
const TELEGRAM = { botId: '1001', chatId: '-2001', topicId: '301', userId: '401' } as const;
const BRAIN = 'fixture';
const past = '2020-01-01T00:00:00.000Z';
const far = '2999-01-01T00:00:00.000Z';
const minute = 60_000;

type World = {
  admin: ConnectionPool; app: ConnectionPool; provisioner: ConnectionPool; broker: ConnectionBroker;
  telegramOwner: TenantContext; cliOwner: TenantContext; close(): Promise<void>;
};
let world: Promise<World> | undefined;

/** Stops the shared container; registered once on the reconcile group. */
export async function stopCritiqueWorld() {
  const opened = world;
  world = undefined;
  if (opened) await (await opened).close();
}

const sessionFor = (subject: Subject, role: 'owner' | 'service', channel: 'cli' | 'gogo_telegram' | 'worker', sessionId: string) => ({
  version: 1, channel, authenticatedActorId: subject.actorId, selectedPrincipal: { version: 1, scope: gogo, role, subject },
  boundScope: gogo, scopeEpoch: epoch, sessionId, ...(channel === 'gogo_telegram' && { telegram: TELEGRAM }),
});

async function openWorld(): Promise<World> {
  const pg = await startPostgres();
  const pools: ConnectionPool[] = [];
  const open = (user?: string, password?: string, max = 2) => {
    const url = new URL(pg.getConnectionUri());
    if (user) { url.username = user; url.password = password ?? ''; }
    const pool = postgresPool(url.toString(), max);
    pools.push(pool);
    return pool;
  };
  const close = async () => {
    try { await Promise.all(pools.map(pool => pool.end())); } finally { await pg.stop(); }
  };
  try {
    const admin = open();
    await bootstrap(admin);
    // A non-superuser provision login, so enroll's pin checks run under the real role predicates (F-05).
    await withConnection(admin, sql => sql.query(
      "CREATE ROLE critique_provision_fixture LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS IN ROLE v2_provision PASSWORD 'critique-provision'"));
    const app = open('v2_app_fixture', 'v2-app-fixture', 4);
    const provisioner = open('critique_provision_fixture', 'critique-provision');
    const cli = createTrustedAdapter(() => sessionFor(owner, 'owner', 'cli', 'critique-cli'))(null);
    const telegram = createTrustedAdapter(() => sessionFor(owner, 'owner', 'gogo_telegram', 'critique-telegram'), gogo)(null);
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query('UPDATE v2.recovery_gate SET is_open=true, watermark=$1, head=$2', [genesis.sequence, genesis.hash]);
      for (const scope of [organization, workspace, gogo]) {
        await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING',
          ['organization', scope.organizationId, 'workspaceId' in scope ? scope.workspaceId : '', 'productId' in scope ? scope.productId : '']);
      }
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,'owner',$4,ARRAY['command','reason','verify','owner-review'],ARRAY['read','export','goal_read','command'])`,
      [scopeKey(gogo), owner.principalId, owner.actorId, epoch]);
      await seedFixtureIdentity(sql, cli);
      await seedFixtureIdentity(sql, telegram);
      // The scheduled source of every fixture plan: brain `fixture`, artifact evidence-1@2, one document and source.
      const key = [scopeKey(gogo), BRAIN];
      const source = { version: 1, scope: gogo, brainId: BRAIN, sourceId: 'fixture-source', sourceRevision: 'rev-1', aclRevision: 1,
        collectorPrincipalId: owner.principalId, observedAt: past, digest: hash };
      const document = { version: 1, scope: gogo, brainId: BRAIN, documentId: 'fixture-document', classification: 'private',
        digest: hash, source, freshUntil: far };
      await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)', [...key,
        owner.principalId, 'fixture-key', { version: 1, kind: 'product', scope: gogo, brainId: BRAIN, ownerPrincipalId: owner.principalId,
          keyId: 'fixture-key' }]);
      await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [...key, source.sourceId, source.sourceRevision, source]);
      await sql.query(`INSERT INTO v2.documents
        (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
        VALUES ($1,$2,$3,$4,$5,1,1,$6,$7,1)`, [...key, document.documentId, source.sourceId, source.sourceRevision, far, document]);
      await sql.query('INSERT INTO v2.artifacts VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [...key, 'evidence-1', 2, hash, randomBytes(32), 'fixture-key']);
      await sql.query('INSERT INTO v2.artifact_documents VALUES ($1,$2,$3,$4,$1,$2,$5,$6,$7,1)',
        [...key, 'evidence-1', 2, document.documentId, source.sourceRevision, hash]);
    }));
    const telegramOwner = await resolveFixtureIdentity(admin, telegram, journal);
    const cliOwner = await resolveFixtureIdentity(admin, cli, journal);
    return { admin, app, provisioner, broker: fixtureBroker(app, journal), telegramOwner, cliOwner, close };
  } catch (error) {
    await close();
    throw error;
  }
}

const shared = () => world ??= openWorld();

type Goal = { path: GoalPath; plan: PlanVersion; ticket: ReviewTicket; review: PlanReviewAuthority };

async function seedGoal(w: World, label: string, ticketTtlMs = 30 * minute): Promise<Goal> {
  const path = { scope: gogo, goalId: `ca-${label}` };
  const planPath = { ...path, planId: `${path.goalId}-plan` };
  const base = planAuthority().plan;
  const tasks = base.tasks.map(task => ({ ...task, path: { ...planPath, taskId: task.path.taskId } }));
  const plan: PlanVersion = { ...base, path: planPath, tasks,
    planning: planningMetadata({ requestedBy: base.requestedBy, tasks, evidence: base.evidence }, environmentId) };
  const ticket = ReviewTicket.parse({ reviewId: randomUUID(), owner, sessionId: w.telegramOwner.sessionId, membershipEpoch: epoch,
    telegram: TELEGRAM, commandRevision: 1, scopeEpoch: epoch, expiresAt: new Date(Date.now() + ticketTtlMs).toISOString(),
    plan: { path: planPath, digest: planDigest(plan), revision: plan.revision, manifestDigest: canonicalDigest(plan.planning.provenance),
      taskId: null, confirmationDigest: hash },
    question: null, runApprovalId: null, buttons: [{ token: randomBytes(16).toString('base64url'), kind: 'approve' }] });
  await withConnection(w.admin, client => transaction(client, async sql => {
    const key = [scopeKey(gogo), path.goalId];
    await sql.query('INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)',
      [...key, owner.principalId, owner.actorId, { version: 1, path, owner, environmentId, phase: 'planning',
        workflowSequence: 0, projectionLag: 0, objective: label, createdAt: past }]);
    await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...key, planPath.planId, plan.revision, planDigest(plan), plan, planBytes(plan)]);
    for (const task of tasks) await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [...key, planPath.planId, task.path.taskId]);
    for (const [sequence, kind] of [[1, 'plan_published'], [2, 'owner_review_opened']] as const) {
      const commandId = `${path.goalId}-${kind}`;
      const event = { path, kind, eventId: commandId, commandId, sequence };
      await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
        [...key, commandId, owner.actorId, owner.principalId, canonicalDigest(event), event]);
      await sql.query('INSERT INTO v2.outbox(scope_id,goal_id,sequence,command_id,event_id,body) VALUES ($1,$2,$3,$4,$4,$5)',
        [...key, sequence, commandId, event]);
    }
    await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,plan_id,scope_epoch,revision,sequence,workflow_key)
      VALUES ($1,$2,$3,$4,1,2,$5)`, [...key, planPath.planId, epoch, workflowKey(environmentId, path)]);
    await sql.query('INSERT INTO v2.owner_reviews (scope_id,goal_id,review_id,sequence,body) VALUES ($1,$2,$3,2,$4)',
      [...key, ticket.reviewId, ticket]);
    await sql.query(`INSERT INTO v2.goal_evidence_bindings
      (scope_id,goal_id,artifact_scope_id,brain_id,evidence_id,revision,digest,origin,lineage) VALUES ($1,$2,$1,$3,'evidence-1',2,$4,$5,$6)`,
    [...key, BRAIN, hash, { kind: 'input', locator: 'evidence-1' }, []]);
  }));
  await seedPlanCritique(w.admin, w.cliOwner, plan);
  return { path, plan, ticket, review: fixtureReview(plan.path) ?? assert.fail('fixture review') };
}

type Verifier = { subject: Subject; context: TenantContext; verifier: CritiqueVerifier; pinId: string;
  key: ReturnType<typeof generateKeyPairSync>; grants: { read: Grant; export: Grant } };

const resolvePlanDigests: CommandAuthority['resolvePlanDigests'] = (_context, path) => {
  const review = fixtureReview(path);
  return Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash, ...(review && { review }) });
};

async function addVerifier(w: World, label: string, subject: Subject = { actorId: `ca-v-${label}`, principalId: `ca-v-${label}` }) {
  const context = createTrustedAdapter(() => sessionFor(subject, 'service', 'worker', `ca-worker-${label}`))(null);
  const grantOf = (action: 'read' | 'export', purpose: string): Extract<Grant, { kind: 'direct' }> => ({
    version: 1, kind: 'direct', grantId: `ca-${label}-${action}`, revision: 1, revokeEpoch: 0, policyVersion: 'policy-1',
    grantor: owner, grantee: subject, granteeScope: gogo, issuedAt: past, expiresAt: far, delegationAllowed: false,
    capability: { version: 1, capabilityId: 'critique-verify', action, purpose, exportAllowed: action === 'export',
      resource: { scope: gogo, kind: 'brain', resourceId: BRAIN } } });
  const grants = { read: grantOf('read', 'reason'), export: grantOf('export', 'verify') };
  await withConnection(w.admin, client => transaction(client, async sql => {
    await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$3,'service',$4,ARRAY['command','reason','verify'],ARRAY['read','export','command'])`,
    [scopeKey(gogo), subject.principalId, subject.actorId, epoch]);
    await seedFixtureIdentity(sql, context);
  }));
  await provision(w.admin, async sql => {
    await storeGrant(sql, grants.read, w.cliOwner);
    await storeGrant(sql, grants.export, w.cliOwner);
  });
  const resolved = await resolveFixtureIdentity(w.admin, context, journal);
  const key = generateKeyPairSync('ed25519');
  const keyDigest = spkiDigest(key.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'));
  const pinId = `ca-pin-${label}`;
  await enrollCritiqueVerifierPin(w.provisioner, { pinId, memberScope: scopeKey(gogo), subject, keyDigest });
  const ref = { grantId: grants.export.grantId, revision: 1, revokeEpoch: 0 };
  const config: CritiqueVerifierConfig = {
    environmentId, context: resolved, key,
    async resolvePlanDigests(context, path) {
      const bindings = await resolvePlanDigests(context, path);
      const review = bindings.review ?? assert.fail('fixture review');
      return { ...bindings, review: { ...review, async readEvidence(reader, target, sources, signal, stage) {
        const observed = await review.readEvidence(reader, target, sources, signal, stage);
        if (stage === 'citation') return observed;
        const consentGrants = await w.broker.run(reader, { purpose: 'verify', action: 'export' }, async sql => {
          const receipts = [];
          for (const source of sources) {
            const { rows } = await sql.query("SELECT v2.evidence_grant($1,$2,$3,$4,'brain',$5) AS allowed",
              [scopeKey(source.scope), ref.grantId, ref.revision, ref.revokeEpoch, source.brain]);
            assert.equal(rows[0]?.allowed, true);
            receipts.push(ref);
          }
          return receipts;
        });
        return { ...observed, consentGrants };
      } } };
    },
    session: work => w.broker.run(resolved, { purpose: 'command', action: 'read' }, work),
    grant: { ref, resourceScope: gogo, brainId: BRAIN, expiresAt: far },
  };
  return { subject, context: resolved, verifier: new CritiqueVerifier(config), pinId, key, grants } satisfies Verifier;
}

const gate = critiqueAttestationGate(environmentId);

/** The Owner's Telegram decision transaction, reduced to the gate: live critique checks, then the real gate. */
function duyet(w: World, goal: Goal, options: { ticket?: ReviewTicket; plan?: PlanVersion; commandId?: string;
  after?: (sql: Sql) => Promise<void> } = {}) {
  const plan = options.plan ?? goal.plan;
  return w.broker.run(w.telegramOwner, { purpose: 'command', action: 'read' }, async sql => {
    const checks = await planCritiqueChecks(sql, goal.plan, goal.review);
    await gate.consume(sql, { context: w.telegramOwner, plan, ticket: options.ticket ?? goal.ticket,
      commandId: options.commandId ?? `${goal.path.goalId}-duyet`, review: goal.review, checks });
    await options.after?.(sql);
  });
}

type Row = { attestation_id: string; consumed_command_id: string | null };
const attestations = async (w: World, goal: Goal) => (await withConnection(w.admin, sql => sql.query(
  `SELECT attestation_id, consumed_command_id FROM v2.critique_attestations WHERE (scope_id,goal_id)=($1,$2)
   ORDER BY recorded_at, attestation_id`, [scopeKey(gogo), goal.path.goalId]))).rows as Row[];
const consumed = async (w: World, goal: Goal) => (await attestations(w, goal)).filter(row => row.consumed_command_id !== null).length;

/** A Duyệt that must deny with `code` and leave the attestation unconsumed. */
async function denied(w: World, goal: Goal, code: string, options?: Parameters<typeof duyet>[2]) {
  await assert.rejects(duyet(w, goal, options), { message: code });
  assert.equal(await consumed(w, goal), 0);
}

/** Re-signs a recorded attestation with changed claims and records it through the verifier's own session. */
async function resign(w: World, v: Verifier, signed: SignedCritiqueAttestation, change: (claims: Record<string, unknown>) => void) {
  const claims = structuredClone(signed.claims) as unknown as Record<string, unknown>;
  claims.attestationId = `ca-${randomUUID()}`;
  claims.nonce = randomBytes(32).toString('hex');
  change(claims);
  const proof = issuerProof(critiqueAttestationDigest(claims as unknown as SignedCritiqueAttestation['claims']), v.key);
  await w.broker.run(v.context, { purpose: 'command', action: 'read' }, sql => sql.query(
    'SELECT v2.record_critique_attestation($1::jsonb,$2::jsonb) AS receipt', [JSON.stringify(claims), JSON.stringify(proof)]));
  return claims;
}

const providerSql = (w: World, statement: string, parameters: unknown[]) =>
  withConnection(w.admin, sql => sql.query(statement, parameters));

export async function critiqueValidDuyet() {
  const w = await shared();
  const goal = await seedGoal(w, 'valid');
  const v = await addVerifier(w, 'valid');
  const signed = await v.verifier.attest(goal.path, goal.ticket.reviewId);
  assert.equal(signed.claims.decision, 'approve');
  await duyet(w, goal);
  assert.deepEqual(await attestations(w, goal), [{ attestation_id: signed.claims.attestationId, consumed_command_id: `${goal.path.goalId}-duyet` }]);
}

export async function critiqueCommandsReplay() {
  const w = await shared();
  const goal = await seedGoal(w, 'commands');
  const v = await addVerifier(w, 'commands');
  const signed = await v.verifier.attest(goal.path, goal.ticket.reviewId);
  const grantFor = (action: 'approve' | 'respond'): Extract<Grant, { kind: 'direct' }> => ({
    ...v.grants.export, grantId: goal.path.goalId + '-' + action, grantee: owner,
    capability: { ...ownerCapability, action, resource: { ...goal.plan.path, kind: 'approval', taskId: null,
      resourceId: goal.plan.path.planId } },
  });
  const approve = grantFor('approve');
  const respond = grantFor('respond');
  await provision(w.admin, async sql => {
    await storeGrant(sql, approve, w.cliOwner);
    await storeGrant(sql, respond, w.cliOwner);
  });
  const principals = new PrincipalBroker(w.app, journal, fixtureDeployment, () => Promise.reject(new Error('already resolved')));
  const commands = new Commands(principals.transactions, { gate: new PolicyGate(principals),
    grant: () => Promise.resolve({ grantId: respond.grantId, revision: 1, revokeEpoch: 0 }) }, emptyGoalIntake, {
    resolvePlanDigests, resolveDecision: () => Promise.reject(new Error('unexpected direct decision')),
    resolveReplan: () => Promise.reject(new Error('unexpected replan')),
    telegramCritique: gate, reviewTelegramProduct: gogo, verifyReviewTopic: (_context, path, address) =>
      Promise.resolve(canonicalDigest(path) === canonicalDigest(goal.path) && canonicalDigest(address) === canonicalDigest(TELEGRAM)),
    authorizeReviewDecision: () => Promise.resolve({ grants: grantAuthority([approve]),
      authorization: { capability: approve.capability, grant: { grantId: approve.grantId, revision: 1, revokeEpoch: 0 } } }),
  });
  const commandId = 'ca-commands-duyet';
  const command = { kind: 'respond_owner_review', path: goal.path, commandId, eventId: commandId, correlationId: commandId,
    expectedRevision: goal.ticket.commandRevision, reviewId: goal.ticket.reviewId, token: goal.ticket.buttons[0]!.token,
    planDigest: planDigest(goal.plan), response: { kind: 'approve' } };
  const receipt = await commands.execute(w.telegramOwner, command);
  assert.equal(receipt.kind, 'approval');
  assert.equal(receipt.commandId, commandId);
  assert.deepEqual(await commands.execute(w.telegramOwner, command), receipt);
  assert.deepEqual((await providerSql(w, 'SELECT command_id FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)',
    [scopeKey(gogo), goal.path.goalId])).rows, [{ command_id: commandId }]);
  assert.deepEqual(await attestations(w, goal), [{ attestation_id: signed.claims.attestationId, consumed_command_id: commandId }]);
}

export async function critiqueVerifierFirst() {
  const w = await shared();
  const subject = 'ca-verifier-first';
  const fingerprint = spkiDigest(generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'));
  await providerSql(w, `INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
    VALUES ($1,$2,$2,'service',$3,ARRAY['command'],ARRAY['command'])`, [scopeKey(gogo), subject, epoch]);
  const workerInsert = 'INSERT INTO v2.g5_worker_key_pin(environment_id,spki_digest) VALUES ($1,$2)';
  await withConnection(w.provisioner, async enrolling => withConnection(w.provisioner, async worker => {
    const pid = (await worker.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid;
    await worker.query('SET ROLE v2_provision');
    try {
      let workerResult: Promise<unknown> | undefined;
      await transaction(enrolling, async sql => {
        await sql.query('SET LOCAL ROLE v2_provision');
        await sql.query('SELECT v2.enroll_critique_verifier_pin($1,$2,$3,$3,$4)', [subject, scopeKey(gogo), subject, fingerprint]);
        workerResult = worker.query(workerInsert, [environmentId, fingerprint]).then(() => null, (error: unknown) => error);
        // Observe the actual database wait before allowing verifier enrollment to commit.
        const deadline = Date.now() + 3000;
        while (!(await sql.query('SELECT pg_backend_pid() = ANY(pg_blocking_pids($1)) AS waiting', [pid])).rows[0]?.waiting) {
          assert.ok(Date.now() < deadline, 'worker must wait for verifier enrollment');
          await sleep(10);
        }
      });
      const error = await workerResult;
      assert.ok(error instanceof Error);
      assert.equal(error.message, 'critique_pin_not_independent');
      await assert.rejects(worker.query(workerInsert, [environmentId, fingerprint]), { message: 'critique_pin_not_independent' });
    } finally {
      await worker.query('RESET ROLE');
    }
  }));
}

export async function critiqueReplayOneConsume() {
  const w = await shared();
  const goal = await seedGoal(w, 'replay');
  const v = await addVerifier(w, 'replay');
  const signed = await v.verifier.attest(goal.path, goal.ticket.reviewId);
  await duyet(w, goal);
  // The same receipt recorded again is the same row, and a second Duyệt finds nothing open to consume.
  const again = await w.broker.run(v.context, { purpose: 'command', action: 'read' }, sql => sql.query(
    'SELECT v2.record_critique_attestation($1::jsonb,$2::jsonb) AS receipt', [JSON.stringify(signed.claims), JSON.stringify(signed.proof)]));
  assert.equal((again.rows[0]?.receipt as { attestationId: string }).attestationId, signed.claims.attestationId);
  await assert.rejects(duyet(w, goal, { commandId: `${goal.path.goalId}-again` }), { message: 'critique_attestation_required' });
  assert.equal(await consumed(w, goal), 1);
  assert.equal((await attestations(w, goal)).length, 1);
}

export async function critiqueRollback() {
  const w = await shared();
  const goal = await seedGoal(w, 'rollback');
  const v = await addVerifier(w, 'rollback');
  await v.verifier.attest(goal.path, goal.ticket.reviewId);
  // The approval transaction fails after the gate: the consumption rolls back with it.
  await assert.rejects(duyet(w, goal, { after: () => Promise.reject(new Error('approval_write_failed')) }), { message: 'approval_write_failed' });
  assert.equal(await consumed(w, goal), 0);
  await duyet(w, goal);
  assert.equal(await consumed(w, goal), 1);
}

export async function critiqueWrongTicketOrDecision() {
  const w = await shared();
  const goal = await seedGoal(w, 'ticket');
  const v = await addVerifier(w, 'ticket');
  const signed = await v.verifier.attest(goal.path, goal.ticket.reviewId);
  // Another ticket of the same Goal has no attestation; a moved ticket field no longer matches the signed digest.
  await denied(w, goal, 'critique_attestation_required', { ticket: { ...goal.ticket, reviewId: randomUUID() } });
  await denied(w, goal, 'critique_attestation_ticket', { ticket: { ...goal.ticket, commandRevision: goal.ticket.commandRevision + 1 } });
  // A non-approve decision is never recorded.
  await assert.rejects(resign(w, v, signed, claims => { claims.decision = 'reject'; }), { message: 'critique_attestation_proof' });
  await duyet(w, goal);
}

export async function critiquePlanChange() {
  const w = await shared();
  const goal = await seedGoal(w, 'plan');
  const v = await addVerifier(w, 'plan');
  await v.verifier.attest(goal.path, goal.ticket.reviewId);
  // The live plan the decision transaction locked differs from the signed one (revision, then base revision).
  await denied(w, goal, 'critique_attestation_plan', { plan: { ...goal.plan, revision: goal.plan.revision + 1 } });
  const rebased = goal.plan.tasks.map(task => ({ ...task, baseRevision: 'revision-b' }));
  await denied(w, goal, 'critique_attestation_plan', { plan: { ...goal.plan, tasks: rebased } });
  await duyet(w, goal);
}

export async function critiqueSourceChange() {
  const w = await shared();
  const goal = await seedGoal(w, 'source');
  const v = await addVerifier(w, 'source');
  await v.verifier.attest(goal.path, goal.ticket.reviewId);
  await providerSql(w, `UPDATE v2.documents SET acl_revision=acl_revision+1 WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`,
    [scopeKey(gogo), BRAIN, 'fixture-document']);
  await denied(w, goal, 'critique_attestation_evidence');
}

export async function critiqueGrantChange() {
  const w = await shared();
  const goal = await seedGoal(w, 'grant');
  const v = await addVerifier(w, 'grant');
  await v.verifier.attest(goal.path, goal.ticket.reviewId);
  // F-01: the citation (read) grant the collector used is revoked; the signed export grant is still live.
  await providerSql(w, `UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE (scope_id,grant_id)=($1,$2)`,
    [scopeKey(gogo), v.grants.read.grantId]);
  await denied(w, goal, 'critique_attestation_evidence');
}

export async function critiqueMembershipChange() {
  const w = await shared();
  const goal = await seedGoal(w, 'member');
  const v = await addVerifier(w, 'member');
  await v.verifier.attest(goal.path, goal.ticket.reviewId);
  await providerSql(w, `UPDATE v2.memberships SET epoch=epoch+1 WHERE (scope_id,actor_id,principal_id)=($1,$2,$3)`,
    [scopeKey(gogo), v.subject.actorId, v.subject.principalId]);
  await denied(w, goal, 'critique_attestation_membership');
}

export async function critiqueRevokeKillExpiry() {
  const w = await shared();
  const revoked = await seedGoal(w, 'revoke');
  const rv = await addVerifier(w, 'revoke');
  await rv.verifier.attest(revoked.path, revoked.ticket.reviewId);
  await revokeCritiqueVerifierPin(w.provisioner, rv.pinId, 'v2_provision');
  await denied(w, revoked, 'critique_attestation_signature');

  const killed = await seedGoal(w, 'kill');
  const kv = await addVerifier(w, 'kill');
  await kv.verifier.attest(killed.path, killed.ticket.reviewId);
  await providerSql(w, 'UPDATE v2.delegation_kill_fence SET epoch=epoch+1 WHERE singleton', []);
  await denied(w, killed, 'critique_attestation_killed');

  // The attestation never outlives its ticket: both lapse, and nothing is left to consume.
  const expiring = await seedGoal(w, 'expiry', 6_000);
  const ev = await addVerifier(w, 'expiry');
  const signed = await ev.verifier.attest(expiring.path, expiring.ticket.reviewId);
  assert.ok(Date.parse(signed.claims.expiresAt) <= Date.parse(expiring.ticket.expiresAt));
  await sleep(Math.max(0, Date.parse(signed.claims.expiresAt) - Date.now()) + 500);
  await denied(w, expiring, 'critique_attestation_required');
  assert.equal((await attestations(w, expiring)).length, 1);
}

export async function critiqueNonIndependentVerifier() {
  const w = await shared();
  const goal = await seedGoal(w, 'independence');
  const keyDigest = (key: ReturnType<typeof generateKeyPairSync>) =>
    spkiDigest(key.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'));
  // The Goal Owner is no service member: no pin.
  await assert.rejects(enrollCritiqueVerifierPin(w.provisioner, { pinId: 'ca-pin-owner', memberScope: scopeKey(gogo), subject: owner,
    keyDigest: keyDigest(generateKeyPairSync('ed25519')) }), { message: 'critique_pin_not_independent' });
  // F-05: the SQL entry itself refuses the worker key pin, with no Node pre-check.
  const workerKey = generateKeyPairSync('ed25519');
  await providerSql(w, 'INSERT INTO v2.g5_worker_key_pin (environment_id, spki_digest) VALUES ($1,$2) ON CONFLICT DO NOTHING',
    [environmentId, keyDigest(workerKey)]);
  const pinned = (await providerSql(w, 'SELECT spki_digest FROM v2.g5_worker_key_pin', [])).rows[0]?.spki_digest as string;
  const service = { actorId: 'ca-v-worker-key', principalId: 'ca-v-worker-key' };
  await providerSql(w, `INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
    VALUES ($1,$2,$3,'service',$4,ARRAY['command'],ARRAY['command'])`, [scopeKey(gogo), service.principalId, service.actorId, epoch]);
  await assert.rejects(enrollCritiqueVerifierPin(w.provisioner, { pinId: 'ca-pin-worker-key', memberScope: scopeKey(gogo), subject: service,
    keyDigest: pinned }), { message: 'critique_pin_not_independent' });
  // A critic of this plan as verifier: pinned, but the verifier refuses to sign.
  const critic = await addVerifier(w, 'critic', reviewer);
  await assert.rejects(critic.verifier.attest(goal.path, goal.ticket.reviewId), { message: 'critique_verifier_verifier_not_independent' });
  assert.equal((await attestations(w, goal)).length, 0);
}

export async function critiqueWrongPurpose() {
  const w = await shared();
  const goal = await seedGoal(w, 'purpose');
  const v = await addVerifier(w, 'purpose');
  const signed = await v.verifier.attest(goal.path, goal.ticket.reviewId);
  await assert.rejects(resign(w, v, signed, claims => {
    (claims.verifier as { purpose: string }).purpose = 'verify';
  }), { message: 'critique_attestation_proof' });
  assert.equal((await attestations(w, goal)).length, 1);
}

export async function critiqueNullTicket() {
  const w = await shared();
  const goal = await seedGoal(w, 'null-ticket');
  const v = await addVerifier(w, 'null-ticket');
  await assert.rejects(w.broker.run(v.context, { purpose: 'command', action: 'read' }, sql => sql.query(
    'SELECT v2.critique_attestation_context($1,$2,NULL::uuid)', [scopeKey(gogo), goal.path.goalId])),
  { message: 'critique_ticket_unavailable', code: '42501' });
}

export async function critiqueVerifierBoundToOpenTicket() {
  const w = await shared();
  const goal = await seedGoal(w, 'bound');
  const other = await seedGoal(w, 'bound-other');
  const v = await addVerifier(w, 'bound');
  const context = (path: GoalPath, reviewId: string) => w.broker.run(v.context, { purpose: 'command', action: 'read' }, sql =>
    sql.query('SELECT v2.critique_attestation_context($1,$2,$3) AS view', [scopeKey(path.scope), path.goalId, reviewId]));
  // F-04: another Goal's ticket id, or an id that is no open ticket, reads nothing of the Goal.
  await assert.rejects(context(goal.path, other.ticket.reviewId), { message: 'critique_ticket_unavailable' });
  await assert.rejects(context(goal.path, randomUUID()), { message: 'critique_ticket_unavailable' });
  const view = (await context(goal.path, goal.ticket.reviewId)).rows[0]?.view as Record<string, unknown>;
  assert.equal(view.ticketDigest, canonicalDigest(goal.ticket));
  for (const { token } of goal.ticket.buttons) assert.ok(!JSON.stringify(view).includes(token));
  // Once the ticket is answered, the verifier reads nothing of that Goal through the definer policies.
  await withConnection(w.admin, client => transaction(client, async sql => {
    const event = { path: goal.path, kind: 'owner_review_responded', eventId: 'bound-r', commandId: 'bound-r', sequence: 3 };
    await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
      [scopeKey(gogo), goal.path.goalId, 'bound-r', owner.actorId, owner.principalId, canonicalDigest(event), event]);
    await sql.query('INSERT INTO v2.outbox(scope_id,goal_id,sequence,command_id,event_id,body) VALUES ($1,$2,3,$3,$3,$4)',
      [scopeKey(gogo), goal.path.goalId, 'bound-r', event]);
    await sql.query('INSERT INTO v2.owner_review_responses (scope_id,goal_id,review_id,sequence,body) VALUES ($1,$2,$3,3,$4)',
      [scopeKey(gogo), goal.path.goalId, goal.ticket.reviewId, { kind: 'reject' }]);
  }));
  await assert.rejects(context(goal.path, goal.ticket.reviewId), { message: 'critique_ticket_unavailable' });
}

export async function critiqueCliRegression() {
  const w = await shared();
  const goal = await seedGoal(w, 'cli');
  // The CLI decision path still runs both halves of the critique itself and needs no attestation.
  const schedule = await w.broker.run(w.cliOwner, { purpose: 'command', action: 'read' },
    sql => checkPlanReview(sql, w.cliOwner, goal.plan, resolvePlanDigests));
  assert.equal(schedule.manifestDigest, canonicalDigest(goal.plan.planning.provenance));
  // And a CLI session can never consume an attestation.
  await assert.rejects(w.broker.run(w.cliOwner, { purpose: 'command', action: 'read' }, sql => sql.query(
    'SELECT v2.consume_critique_attestation($1,$2,$3,$4,$5)', [scopeKey(gogo), goal.path.goalId, goal.ticket.reviewId, 'ca-none', 'cli'])),
  { message: 'critique_attestation_denied' });
  assert.equal((await attestations(w, goal)).length, 0);
}

export async function critiqueRevokeRace() {
  const w = await shared();
  // Approval first: the revoke waits on the pin row the approval holds FOR SHARE, and commits only after it.
  const first = await seedGoal(w, 'race-a');
  const fv = await addVerifier(w, 'race-a');
  await fv.verifier.attest(first.path, first.ticket.reviewId);
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  let gated!: () => void;
  const consumedInTx = new Promise<void>(resolve => { gated = resolve; });
  const approval = duyet(w, first, { after: async () => { gated(); await held; } });
  await consumedInTx;
  let revokedAt = 0;
  const revoke = revokeCritiqueVerifierPin(w.provisioner, fv.pinId, 'v2_provision').then(receipt => { revokedAt = Date.now(); return receipt; });
  await sleep(500);
  assert.equal(revokedAt, 0, 'revoke must wait for the approval holding the pin');
  const committedAt = Date.now();
  release();
  await approval;
  await revoke;
  assert.ok(revokedAt >= committedAt);
  assert.equal(await consumed(w, first), 1);

  // Revoke first: committed between the candidate read and the consumption, PostgreSQL sees the revoked pin.
  const second = await seedGoal(w, 'race-b');
  const sv = await addVerifier(w, 'race-b');
  const signed = await sv.verifier.attest(second.path, second.ticket.reviewId);
  const result = await w.broker.run(w.telegramOwner, { purpose: 'command', action: 'read' }, async sql => {
    const candidate = (await sql.query('SELECT v2.critique_attestation_candidate($1,$2,$3) AS candidate',
      [scopeKey(gogo), second.path.goalId, second.ticket.reviewId])).rows[0]?.candidate;
    assert.ok(candidate);
    await revokeCritiqueVerifierPin(w.provisioner, sv.pinId, 'v2_provision');
    return (await sql.query('SELECT v2.consume_critique_attestation($1,$2,$3,$4,$5) AS result',
      [scopeKey(gogo), second.path.goalId, second.ticket.reviewId, signed.claims.attestationId, 'race-b'])).rows[0]?.result;
  });
  assert.equal(result, 'pin');
  assert.equal(await consumed(w, second), 0);
}
