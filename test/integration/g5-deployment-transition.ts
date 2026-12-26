import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { deploymentTransitionBytes, type DeploymentTransitionClaims } from '../../src/contracts/deployment-transition.ts';
import { canonicalDigest, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { ApprovalSchema, type PlanVersion } from '../../src/contracts/domain.ts';
import { rolePolicyDigest, type RolePolicy } from '../../src/contracts/policy.ts';
import { id, digest, revision } from '../../src/contracts/scope.ts';
import { G5AttemptReviewSchema, G5ManifestSchema } from '../../src/entry/g5-attempt-contracts.ts';
import { runRenewalRoots, workflowKey } from '../../src/persistence/commands.ts';
import { migrate, postgresPool, scopeKey, withConnection, type ConnectionPool, type Sql } from '../../src/persistence/postgres.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { BuilderUsageBindingSchema } from '../../src/execution/adapter.ts';
import { GrantSchema } from '../../src/contracts/expansion.ts';
import { admittedSuccessorSchema, seedEmptyPublishLedger } from '../fixtures/g5-claim-successor.ts';
import { pilotArtifactSigner } from './g5-pilot.ts';

const exec = promisify(execFile);
const json = async (path: string): Promise<unknown> => JSON.parse(await readFile(path, 'utf8'));
// Digest emitted by the pre-#440 release for the shipped pilot policy.
export const legacyPilotPolicyDigest = '49c179eb384fb62b942f4ebad7199bc5c1c3215814827abd925316eee4c9240f';
type File = (name: string, body: string | Buffer) => Promise<string>;
type Cli = (verb: string, ...args: string[]) => Promise<unknown>;

export function transitionSource(target: RolePolicy): RolePolicy {
  return { ...target, operations: target.operations.filter(row => row.operationId !== 'usage.append').map(row =>
    row.operationId === 'grant.issue_root' ? { ...row, resourceKinds: ['agent', 'repository'] } : row) };
}

// The restore custodian's database admission: every commissioned G5 login, and each planner service login that has been
// commissioned (tgp1b-step3-review F-07: a planner login keeps its admission across a restore).
export async function admitTransitionLogins(sql: Sql, database: 'transition_clone' | 'current') {
  await sql.query(database === 'current' ? admitCurrent : admitClone);
}
const admission = (target: string) => `DO $$ DECLARE db text := ${target}; login text; BEGIN
  EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', db);
  EXECUTE format('GRANT CREATE ON DATABASE %I TO v2_owner', db);
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO g5_migrate,g5_provision,g5_control,g5_exec_app,g5_recovery,'
    || 'g5_inventory_verifier,g5_doctor,g5_check_ingest', db);
  FOR login IN SELECT rolname FROM pg_roles WHERE rolcanlogin
      AND rolname IN ('g5_planner_verifier','g5_planner_adapter','g5_planner_supervisor') ORDER BY rolname LOOP
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', db, login);
  END LOOP;
END $$`;
const admitClone = admission("'transition_clone'");
const admitCurrent = admission('current_database()');

export async function restoreTransitionDatabase(admin: ConnectionPool, source: PilotConfig, file: File) {
  await withConnection(admin, async sql => {
    const { rows: [row] } = await sql.query('SELECT quote_ident(current_database()) AS name');
    const template = z.string().regex(/^[A-Za-z0-9_]+$|^"[A-Za-z0-9_-]+"$/u).parse(row?.name);
    await sql.query('CREATE DATABASE transition_snapshot TEMPLATE ' + template);
    await sql.query('CREATE DATABASE transition_clone TEMPLATE transition_snapshot');
    // PostgreSQL template copies preserve object ACLs, while database ACLs belong to the restore custodian.
    await admitTransitionLogins(sql, 'transition_clone');
  });
  const database: PilotConfig['database'] = { app: '', doctor: '' };
  for (const [use, path] of Object.entries(source.database) as [keyof PilotConfig['database'], string][]) {
    const url = new URL(await readFile(path, 'utf8'));
    url.pathname = '/transition_clone';
    database[use] = await file('clone-' + use + '.dsn', url.href);
  }
  const migrator = postgresPool(await readFile(database.migrator!, 'utf8'), 1);
  try { await migrate(migrator); }
  finally { await migrator.end(); }
  return database;
}

export async function resignTransitionIdentities(source: PilotConfig, policyDigest: string, ownerKey: KeyObject,
  workerKey: KeyObject, file: File) {
  async function identity<Role extends 'owner' | 'worker'>(role: Role, key: KeyObject) {
    const binding = source.identities[role];
    const { claims: previous } = z.object({ claims: z.record(z.string(), z.unknown()) }).parse(await json(binding.proofFile));
    const claims = { ...previous, policyDigest, expiresAt: new Date(Date.now() + 15 * 60_000).toISOString() };
    const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), key).toString('base64url');
    return { ...binding, proofFile: await file('transition-' + role + '.json', JSON.stringify({ claims, signature })) };
  }
  return { owner: await identity('owner', ownerKey), worker: await identity('worker', workerKey) };
}

export type TransitionFixture = {
  source: PilotConfig;
  target: PilotConfig;
  admin: ConnectionPool;
  file: File;
  cli: Cli;
  configCli: (config: PilotConfig, verb: string, ...args: string[]) => Promise<unknown>;
  plan: PlanVersion;
  approvalId: string;
  logicalRunId: string;
  ownerKey: { privateKey: KeyObject; publicKey: KeyObject };
  prepareTargetCustody: () => Promise<void>;
  withProjection: (config: PilotConfig, work: () => Promise<void>) => Promise<void>;
  deferLegacyBind?: boolean;
  expiredLegacyCallers?: { createGrantId: string; expiresAt: string; grantIds: string[] };
};

export async function rehearsalTransition(t: TestContext, mode: 'terminal' | 'denial-race' | 'prior-edge' | 'preplan',
  fixture: TransitionFixture, closePreplan?: { run: () => Promise<void>; grantId: string }) {
  const { source, target, admin, file, configCli, plan, approvalId, logicalRunId, ownerKey } = fixture;
  const query = (statement: string, parameters: unknown[] = []) => withConnection(admin, sql => sql.query(statement, parameters));
  const scope = scopeKey(plan.path.scope);
  const keys = [scope, plan.path.goalId];
  const from = source.policyDigest;
  const to = target.policyDigest;
  const snapshot = async () => ({
    plan: (await query('SELECT canonical_bytes,digest FROM v2.plan_versions WHERE (scope_id,goal_id)=($1,$2) ORDER BY revision', keys)).rows,
    approval: (await query('SELECT body::text AS bytes FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2) ORDER BY decision_sequence', keys)).rows,
    head: (await query(`SELECT workflow_lineage,recovery_generation::int,workflow_key,plan_id,sequence
      FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, keys)).rows[0],
    ...(mode === 'preplan' && {
      goal: (await query('SELECT * FROM v2.goals WHERE (scope_id,goal_id)=($1,$2)', keys)).rows,
      fullHead: (await query('SELECT * FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', keys)).rows,
    }),
    receipt: (await query("SELECT body FROM v2.inbox WHERE (scope_id,goal_id)=($1,$2) AND body->>'sequence'='1'", keys)).rows,
    ownerPin: (await query('SELECT * FROM v2.g5_owner_key_pin')).rows,
    workerPin: (await query('SELECT * FROM v2.g5_worker_key_pin')).rows,
    gate: (await query('SELECT * FROM v2.recovery_gate')).rows,
    journal: [await readFile(source.custody.witness), await readFile(join(source.custody.directory, 'denials.jsonl'))],
    roots: (await query(`SELECT body::text AS bytes FROM v2.grants WHERE scope_id=$1
      AND grant_id IS DISTINCT FROM $2 ORDER BY grant_id`, [scope, closePreplan?.grantId ?? null])).rows,
    bindings: (await query('SELECT * FROM v2.request_bindings')).rows,
  });
  const members = async () => (await query('SELECT to_jsonb(m) AS body FROM v2.memberships m ORDER BY scope_id,actor_id,principal_id'))
    .rows.map(row => z.record(z.string(), z.unknown()).parse(row.body));
  const state = async (policyDigest: string, receiptCount: number) => {
    assert.deepEqual((await query('SELECT environment_id,policy_digest FROM v2.deployment')).rows,
      [{ environment_id: source.environmentId, policy_digest: policyDigest }]);
    assert.equal((await query('SELECT receipt_id FROM v2.deployment_transition_receipts')).rowCount, receiptCount);
  };
  const baseline = await snapshot();
  assert.equal(baseline.plan.length, 1);
  assert.equal(baseline.bindings.length, mode === 'prior-edge' ? 1 : 0);
  const beforeMembers = await members();
  if (mode !== 'terminal' && mode !== 'preplan') assert.partialDeepStrictEqual(await fixture.cli('doctor'), { policyDigest: from });
  await assert.rejects(configCli(target, 'commission'), /deployment_binding/u);
  await state(from, 0);
  const sourcePath = await file('source-role-policy.json', JSON.stringify(source.rolePolicy));
  const releaseSha = execFileSync('git', ['rev-parse', '--verify', 'HEAD'], { encoding: 'utf8' }).trim();
  const head = z.object({ workflow_lineage: z.uuid(), recovery_generation: revision }).parse(baseline.head);
  const claims: DeploymentTransitionClaims = {
    version: 1, action: 'transition-deployment', environmentId: source.environmentId, releaseSha,
    fromPolicyDigest: from, toPolicyDigest: to, runId: source.dispatch!.runId,
    delta: { usageAppend: { channel: 'worker', resourceKind: 'usage', purpose: 'metering' },
      issueRoot: { role: 'owner', resourceKinds: ['task', 'usage'] } },
    logicalRunId, goalId: plan.path.goalId, workflowId: logicalRunId, workflowLineage: head.workflow_lineage,
    expectedGeneration: head.recovery_generation, planDigest: planDigest(plan), approvalId,
    nonce: 'transition-441', expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
  };
  const ownerPrivate = await file('transition-owner.key', ownerKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const ownerPublic = await file('transition-owner.pub', ownerKey.publicKey.export({ type: 'spki', format: 'pem' }));
  const ownerSign = pilotArtifactSigner(dirname(ownerPrivate), ownerPrivate, ownerPublic, t.signal);
  const proof = await ownerSign('transition-deployment', 'transition', claims);
  const invoke = (path: string, config = target, sourceFile = sourcePath) => configCli(config, 'transition-deployment', sourceFile, path);
  const signed = async (overrides: Partial<DeploymentTransitionClaims>, key = ownerKey.privateKey) => {
    const revised = { ...claims, ...overrides };
    return file('transition-negative.json', JSON.stringify({ claims: revised,
      signature: sign(null, deploymentTransitionBytes(revised), key).toString('base64url') }));
  };

  if (mode === 'preplan') {
    assert.equal(plan.revision, 2);
    assert.ok(closePreplan);
    await assert.rejects(invoke(proof), /transition_goal_lineage/u);
    t.diagnostic('Two Goals: transition-deployment returned transition_goal_lineage as expected');
    await state(from, 0);
    await closePreplan.run();
    assert.deepEqual(await snapshot(), baseline);
    const receipt = await invoke(proof);
    assert.partialDeepStrictEqual(receipt, { environmentId: source.environmentId, fromPolicyDigest: from, toPolicyDigest: to,
      nonce: claims.nonce, receiptId: sha256(deploymentTransitionBytes(claims)) });
    assert.deepEqual(await invoke(proof), receipt);
    await state(to, 1);
    assert.deepEqual(await snapshot(), baseline);
    assert.deepEqual(await members(), beforeMembers);
    t.diagnostic(JSON.stringify({ receipt, releaseSha, goalId: claims.goalId, planRevision: plan.revision,
      planDigest: claims.planDigest, approvalId }));
    return;
  }

  if (mode === 'prior-edge') {
    const edges = await query('SELECT policy_digest FROM v2.run_renewals WHERE (scope_id,goal_id)=($1,$2)', keys);
    assert.deepEqual(edges.rows, [{ policy_digest: from }]);
    await assert.rejects(invoke(proof), /transition_renewal_chain/u);
    await state(from, 0);
    assert.deepEqual(await snapshot(), baseline);
    return;
  }

  if (mode === 'denial-race') {
    const reject = async (path: string, reason: RegExp, config = target, fromFile = sourcePath) => {
      await assert.rejects(invoke(path, config, fromFile), reason);
      await state(from, 0);
    };
    await reject(await signed({}, generateKeyPairSync('ed25519').privateKey), /transition_owner_signature/u);
    const goodProof = z.object({ signature: z.string() }).parse(await json(proof));
    await reject(await file('tampered-transition.json', JSON.stringify({ ...goodProof,
      claims: { ...claims, nonce: 'unsigned-nonce' } })), /transition_owner_signature/u);
    for (const [overrides, reason] of [
      [{ expiresAt: '2000-01-01T00:00:00Z' }, /transition_expired/u],
      [{ environmentId: 'wrong-deployment' }, /transition_environment_run/u],
      [{ releaseSha: 'f'.repeat(40) }, /transition_release/u],
      [{ fromPolicyDigest: 'f'.repeat(64) }, /transition_policy_digest/u],
      [{ toPolicyDigest: 'f'.repeat(64) }, /transition_policy_digest/u],
      [{ goalId: 'other-goal' }, /transition_goal_lineage/u],
      [{ workflowId: 'other-workflow' }, /transition_goal_lineage/u],
      [{ expectedGeneration: claims.expectedGeneration + 1 }, /transition_goal_lineage/u],
      [{ planDigest: 'f'.repeat(64) }, /transition_plan_approval/u],
      [{ approvalId: 'other-approval' }, /transition_plan_approval/u],
    ] as const) await reject(await signed(overrides), reason);

    const excess = { ...target.rolePolicy, operations: target.rolePolicy.operations.map(row => row.operationId === 'usage.append'
      ? { ...row, channels: [...row.channels, 'cli' as const] } : row) };
    const excessDigest = rolePolicyDigest(excess);
    await reject(await signed({ toPolicyDigest: excessDigest }), /transition_policy_delta/u,
      { ...target, rolePolicy: excess, policyDigest: excessDigest });

    const otherScope = { ...plan.path.scope, productId: 'second-product' };
    const otherKey = scopeKey(otherScope);
    const otherKeys = [scope, otherKey, source.identities.owner.subject.principalId, source.identities.owner.subject.actorId, plan.path.goalId];
    await query(`INSERT INTO v2.scopes (root_kind,root_id,workspace,product)
      VALUES ('organization',$1,$2,$3)`, [otherScope.organizationId, otherScope.workspaceId, otherScope.productId]);
    await query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      SELECT $2,principal_id,actor_id,role,epoch,purposes,privileges FROM v2.memberships
      WHERE (scope_id,principal_id,actor_id)=($1,$3,$4)`, otherKeys.slice(0, 4));
    await query(`INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body)
      SELECT $2,'another-goal',owner_id,owner_actor,jsonb_set(body,'{path}',$6::jsonb)
      FROM v2.goals WHERE (scope_id,goal_id,owner_id,owner_actor)=($1,$5,$3,$4)`,
    [...otherKeys, JSON.stringify({ scope: otherScope, goalId: 'another-goal' })]);
    const otherGoal = { scope: otherScope, goalId: 'another-goal' };
    await query(`INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch,workflow_key) VALUES ($1,$2,$3,$4)`,
      [otherKey, otherGoal.goalId, source.identities.owner.epoch, workflowKey(source.environmentId, otherGoal)]);
    await reject(proof, /transition_goal_lineage/u);
    await query("DELETE FROM v2.goal_heads WHERE scope_id=$1 AND goal_id='another-goal'", [otherKey]);
    await query("DELETE FROM v2.goals WHERE scope_id=$1 AND goal_id='another-goal'", [otherKey]);
    await query('DELETE FROM v2.memberships WHERE scope_id=$1', [otherKey]);
    await query('DELETE FROM v2.scopes WHERE scope_id=$1', [otherKey]);

    const approval = ApprovalSchema.parse((await query(`SELECT body FROM v2.approvals
      WHERE (scope_id,goal_id,approval_id)=($1,$2,$3)`, [...keys, approvalId])).rows[0]?.body);
    const agent = runRenewalRoots(plan, approval).find(root => root.kind === 'agent');
    assert.ok(agent);
    assert.equal((await query('SELECT 1 FROM v2.run_renewals WHERE scope_id=$1 AND predecessor=$2',
      [scope, agent.ref.grantId])).rowCount, 0);
    // Inject the committed denial seen by the renewal reader on the restored DB.
    const denial = 'transition-revoked-agent';
    await query(`INSERT INTO v2.denials (sequence,command_id,scope_id,kind,target_id,entry_hash)
      SELECT coalesce(max(sequence),0)+1,$1,$2,'revoke_grant',$3,$4 FROM v2.denials`,
    [denial, scope, agent.ref.grantId, canonicalDigest(denial)]);
    try {
      await reject(proof, /transition_renewal_roots/u);
    } finally {
      await query('DELETE FROM v2.denials WHERE command_id=$1', [denial]);
    }

    await query(`CREATE FUNCTION public.fail_transition_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NOT EXISTS (SELECT 1 FROM v2.deployment WHERE singleton AND policy_digest=NEW.to_policy_digest) THEN
          RETURN NEW;
        END IF;
        RAISE EXCEPTION 'fixture transition receipt failure';
      END $$`);
    await query(`CREATE TRIGGER fail_transition_receipt BEFORE INSERT ON v2.deployment_transition_receipts
      FOR EACH ROW EXECUTE FUNCTION public.fail_transition_receipt()`);
    await reject(proof, /transition_failed/u);
    assert.deepEqual(await snapshot(), baseline);
    await query('DROP TRIGGER fail_transition_receipt ON v2.deployment_transition_receipts');

    const competitor = await signed({ nonce: 'competing-transition' });
    const results = await Promise.allSettled([invoke(proof), invoke(proof), invoke(competitor)]);
    const passing = results.flatMap((result, index) => result.status === 'fulfilled' ? [{ index, receipt: result.value }] : []);
    assert.ok(passing.length > 0);
    assert.ok(passing.every(({ index }) => index < 2) || passing.length === 1 && passing[0]?.index === 2);
    if (passing[0]?.index !== 2) assert.deepEqual(passing.map(entry => entry.receipt), [passing[0]?.receipt, passing[0]?.receipt]);
    for (const result of results) {
      if (result.status === 'rejected') assert.match(String(result.reason), /transition_deployment_binding/u);
    }
    const winner = passing[0]?.index === 2 ? competitor : proof;
    assert.deepEqual(await invoke(winner), passing[0]?.receipt);
    const winnerNonce = winner === proof ? claims.nonce : 'competing-transition';
    await assert.rejects(invoke(await signed({ nonce: winnerNonce, expiresAt: new Date(Date.now() + 540_000).toISOString() })),
      /transition_nonce_conflict/u);
    await state(to, 1);
    assert.deepEqual(await snapshot(), baseline);
    return;
  }

  const receipts = await Promise.all([invoke(proof), invoke(proof)]);
  assert.deepEqual(receipts[0], receipts[1]);
  assert.partialDeepStrictEqual(receipts[0], { environmentId: source.environmentId, fromPolicyDigest: from, toPolicyDigest: to,
    nonce: claims.nonce, receiptId: sha256(deploymentTransitionBytes(claims)) });
  await state(to, 1);
  assert.deepEqual(await snapshot(), baseline);
  assert.deepEqual(await members(), beforeMembers);
  await assert.rejects(configCli({ ...target, identities: source.identities }, 'doctor'), /owner_credential/u);
  await fixture.prepareTargetCustody();
  await configCli(target, 'commission');
  assert.partialDeepStrictEqual(await configCli(target, 'doctor'), { policyDigest: to, environmentId: target.environmentId, temporal: { frontend: 'serving' } });
  assert.deepEqual(await snapshot(), baseline);
  const memberFields = z.object({ purposes: z.array(z.string()), privileges: z.array(z.string()) });
  // Metered planning booked its usage as the worker, so finance predates the transition. Commission adds metering only.
  const workerBefore = beforeMembers.filter(row => row.scope_id === scope && row.actor_id === target.identities.worker.subject.actorId
    && row.principal_id === target.identities.worker.subject.principalId).map(row => memberFields.parse(row));
  assert.equal(workerBefore.length, 1);
  assert.ok(workerBefore[0]?.privileges.includes('finance') && !workerBefore[0].purposes.includes('metering'));
  assert.deepEqual(await members(), beforeMembers.map(row => row.scope_id === scope && row.actor_id === target.identities.worker.subject.actorId
    && row.principal_id === target.identities.worker.subject.principalId
    ? { ...row, purposes: [...memberFields.parse(row).purposes, 'metering'] } : row));
  if (fixture.deferLegacyBind) return;
  if (fixture.expiredLegacyCallers) {
    const { createGrantId, expiresAt, grantIds } = fixture.expiredLegacyCallers;
    const callers = await query(`SELECT grant_id FROM v2.grants WHERE scope_id=$1 AND grant_id=ANY($2::text[])
      AND expires_at=$3::text::timestamptz AND body->>'expiresAt'=$3::text AND expires_at<=clock_timestamp()`,
    [scope, grantIds, expiresAt]);
    assert.equal(callers.rowCount, 3);
    let decisionId: string | undefined;
    await assert.rejects(configCli(target, 'prepare', '--bind-legacy'), (error: { stdout?: string; stderr?: string }) => {
      assert.equal(error.stdout, '');
      decisionId = /^BLOCKED bind_legacy_goal_create grant_invalid_or_expired decision=([0-9a-f]{64})$/mu.exec(error.stderr ?? '')?.[1];
      return Boolean(decisionId);
    });
    assert.deepEqual((await query(`SELECT operation,code,outcome,grant_id FROM v2.policy_decisions WHERE decision_id=$1`, [decisionId])).rows,
      [{ operation: 'goal.create', code: 'grant_invalid_or_expired', outcome: 'deny', grant_id: createGrantId }]);
    assert.deepEqual(await snapshot(), baseline);
    assert.equal((await query(`SELECT 1 FROM v2.request_revisions WHERE (environment_id,scope_id,request_id)=($1,$2,$3)`,
      [target.environmentId, scope, claims.runId])).rowCount, 0);
    t.diagnostic('BLOCKED at prepare --bind-legacy: goal.create/planning expired with both caller grants');
    return;
  }
  const bound = await configCli(target, 'prepare', '--bind-legacy');
  t.diagnostic('prepare --bind-legacy committed before reissue using the live goal.create/planning grant');
  assert.partialDeepStrictEqual(bound, { goalId: claims.goalId, logicalRunId, legacyPilotRunId: claims.runId,
    createReceipt: baseline.receipt[0]?.body, planDigest: claims.planDigest });
  assert.deepEqual(await configCli(target, 'prepare', '--bind-legacy'), bound);
  t.diagnostic(JSON.stringify({ receipt: receipts[0], goalId: claims.goalId, logicalRunId, generation: claims.expectedGeneration }));
}

export async function completeTransitionRun(t: TestContext, fixture: TransitionFixture, predecessor: string,
  checkpointBefore: unknown, issuerKey: KeyObject, costCenterId: string,
  executionHost: (worktree: string, request: string, manifest: string, proof: string) => Promise<NodeJS.ProcessEnv>,
  reconcile: (manifest: z.infer<typeof G5ManifestSchema>, effects: { ref: string; sha: string }) => Promise<void>) {
  const { target, file, configCli, plan, approvalId, logicalRunId, ownerKey } = fixture;
  const cli: Cli = (verb, ...args) => configCli(target, verb, ...args);
  const path = plan.tasks[0]!.path;
  const checkpoint = z.object({ digest, manifest: z.object({ logicalRunId: id, claimRequestId: id, approvalId: id }),
    projection: z.object({ expectedGeneration: revision, resumeFrom: z.literal('claim_successor') }) });
  const before = checkpoint.parse(checkpointBefore);
  const current = checkpoint.parse(await cli('resume-checkpoint', path.goalId));
  assert.equal(current.projection.expectedGeneration, before.projection.expectedGeneration);
  assert.deepEqual(current.manifest, before.manifest);
  assert.partialDeepStrictEqual(current.manifest, { logicalRunId, claimRequestId: predecessor, approvalId });
  const ownerPrivate = await file('resume-owner.key', ownerKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const ownerPublic = await file('resume-owner.pub', ownerKey.publicKey.export({ type: 'spki', format: 'pem' }));
  const signer = pilotArtifactSigner(dirname(ownerPrivate), ownerPrivate, ownerPublic, t.signal);
  await fixture.withProjection(target, async () => {
    for (const kind of ['approval', 'agent', 'repository'] as const) {
      const draft = await cli('renew-export', path.goalId, kind, 'new-' + kind, 'renew-' + kind, 'renew-nonce-' + kind, '1200');
      await cli('renew', path.goalId, await signer('renew', kind, draft));
      const signal = AbortSignal.any([t.signal, AbortSignal.timeout(15_000)]);
      const pending = () => withConnection(fixture.admin, sql => sql.query(`SELECT 1 FROM v2.goal_heads
        WHERE (scope_id,goal_id)=($1,$2) AND sequence<>workflow_sequence`, [scopeKey(path.scope), path.goalId]));
      while ((await pending()).rowCount) await delay(50, undefined, { signal });
    }
  });
  const readyReceipt = await cli('resume-checkpoint', path.goalId);
  const ready = checkpoint.parse(readyReceipt);
  assert.deepEqual(ready.manifest, current.manifest);
  assert.deepEqual(ready.projection, current.projection);
  seedEmptyPublishLedger(target.dispatch!.attempt!.ledgerPath);
  const args = [path.goalId, planDigest(plan), String(plan.scopeEpoch), predecessor];
  const resumed = await cli('resume-claim', ...args, ready.digest, String(ready.projection.expectedGeneration), 'transition-resume');
  if (!admittedSuccessorSchema.safeParse(resumed).success) {
    // Diagnostic only: a refused resume exits 0, so record what it returned and the state it read.
    const pinned = z.object({ manifest: z.object({ stepCursor: z.unknown(), requestRevision: z.unknown(),
      refs: z.array(z.object({ source: z.string() })) }) }).safeParse(readyReceipt).data?.manifest;
    const sources: Record<string, number> = {};
    for (const { source } of pinned?.refs ?? []) sources[source] = (sources[source] ?? 0) + 1;
    const state = await withConnection(fixture.admin, async sql => ({
      head: (await sql.query(`SELECT plan_id,admission_open,workflow_phase,workflow_fenced,workflow_needs_reconciliation,
        workflow_terminal_pending,recovery_readback,recovery_generation::int,sequence::int,workflow_sequence::int,
        workflow_resume_sequence::int FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, [scopeKey(path.scope), path.goalId])).rows,
      claims: (await sql.query(`SELECT request_id,plan_id,disposition,expires_at<=clock_timestamp() AS expired
        FROM v2.scheduler_claims WHERE (scope_id,goal_id)=($1,$2)`, [scopeKey(path.scope), path.goalId])).rows,
      deployment: (await sql.query('SELECT policy_digest FROM v2.deployment')).rows,
    }));
    t.diagnostic('resume-claim refused: ' + JSON.stringify({ resumed, stepCursor: pinned?.stepCursor,
      requestRevision: pinned?.requestRevision, sources, ...state }));
  }
  const successor = admittedSuccessorSchema.parse(resumed);
  assert.notEqual(successor.requestId, predecessor);
  assert.partialDeepStrictEqual(successor, { logicalRunId, predecessorRequestId: predecessor, admitted: true });

  const grantClaims = { version: 1, action: 'issue-grant', environmentId: target.environmentId, policyDigest: target.policyDigest,
    path: { scope: path.scope, goalId: path.goalId }, issuedAt: new Date().toISOString() };
  const usage = await signer('grant', 'builder-usage', { ...grantClaims, kind: 'builder-usage', grantId: 'transition-builder-usage',
    grantee: target.identities.worker.subject, costCenterId });
  const { usageBinding } = z.object({ usageBinding: BuilderUsageBindingSchema }).parse(await cli('issue-grant', path.goalId, usage));
  const verify = await signer('grant', 'verification', { ...grantClaims, kind: 'verification', grantId: 'transition-verification',
    grantee: target.identities.owner.subject, planId: path.planId, taskId: path.taskId,
    expiresAt: new Date(Date.now() + 10 * 60_000).toISOString() });
  const { grant } = z.object({ grant: GrantSchema }).parse(await cli('issue-grant', path.goalId, verify));

  const next = [...args.slice(0, 3), successor.requestId];
  const { worktree, requestFile, manifestFile } = z.object({ worktree: z.string(), requestFile: z.string(), manifestFile: z.string() })
    .parse(await cli('export', ...next));
  const manifest = G5ManifestSchema.parse(await json(manifestFile));
  const { request } = manifest;
  const expiry = new Date(Date.now() + 540_000).toISOString();
  const reviewFile = join(target.dispatch!.tenantRoot, 'g5-attestation-handoff', 'transition-review.json');
  await cli('attest-export', ...next, expiry, '--out', reviewFile);
  const review = G5AttemptReviewSchema.parse(await json(reviewFile));
  const response = join(dirname(reviewFile), 'transition-response.json');
  await writeFile(response, JSON.stringify({ claims: review.claims,
    signature: sign(null, Buffer.from(canonicalDigest(review.claims), 'ascii'), issuerKey).toString('base64url') }), { mode: 0o600 });
  await cli('handover', ...next, dirname(manifestFile));
  await cli('attest-import', ...next, '--in', response);
  const { proofFile } = z.object({ proofFile: z.string() }).parse(await cli('attest', ...next, expiry));
  const env = await executionHost(worktree, requestFile, manifestFile, proofFile);
  env.G5_USAGE_BINDING_PATH = await file('transition-usage-binding.json', JSON.stringify(usageBinding));
  delete env.G5_TEST_VERIFICATION_DB_FILE;
  // The fixture builder reports its turn usage only on this path. The barrier is released before the launch.
  env.G5_TEST_USAGE_LAUNCH_BARRIER = await file('transition-usage-barrier', '');
  await file('transition-usage-barrier.release', '');
  const run = () => exec(process.execPath, ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preload-driver.ts',
    '--import', './src/entry/g5-host-preload.ts', 'src/entry/execution.ts', requestFile], { env: { ...process.env, ...env }, signal: t.signal });
  await assert.rejects(run(), (error: { stdout?: string }) => {
    assert.partialDeepStrictEqual(JSON.parse(error.stdout ?? ''), { status: 'blocked', reason: 'g5_publish_verification_required' });
    return true;
  });
  const { DatabaseSync } = await import('node:sqlite');
  const ledger = new DatabaseSync(target.dispatch!.attempt!.ledgerPath, { readOnly: true });
  let sha: string;
  try { sha = z.object({ sha: z.string() }).parse(ledger.prepare("SELECT json_extract(prepared,'$.sha') AS sha FROM g5_publish").get()).sha; }
  finally { ledger.close(); }
  const checkIds = new Set(plan.tasks[0]!.dod.map(check => check.verificationCheckId));
  assert.ok(checkIds.size);
  for (const verificationCheckId of checkIds) {
    const digest = canonicalDigest({ path: request.path, sha, verificationCheckId });
    const check = { path: request.path, verificationCheckId, exactRevision: sha, result: 'pass',
      evidence: { evidenceId: digest, revision: 1, digest }, verifiedBy: target.identities.owner.subject, grant };
    await cli('record-verification', path.goalId, await signer('verification', 'transition-check',
      { action: 'record-verification', environmentId: target.environmentId, check }));
  }
  const published: unknown = JSON.parse((await run()).stdout);
  assert.partialDeepStrictEqual(published, { status: 'published', sha });
  await reconcile(manifest, z.object({ ref: z.string(), sha: z.string() }).parse(await json(env.G5_TEST_EFFECTS!)));
  // Completion needs the builder's own settlement: a lost response keeps the lifecycle proof outstanding.
  assert.deepEqual((await withConnection(fixture.admin, sql => sql.query(`SELECT c.request_id,l.body->>'outcome' AS outcome,
    l.body#>>'{cost,kind}' AS cost FROM v2.scheduler_claims c
    JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
    JOIN v2.usage_reservations u ON (u.scope_id,u.goal_id,u.run_id,u.invocation_id)=(c.scope_id,c.goal_id,c.run_id,e.body->>'invocationId')
    JOIN v2.usage_ledger l ON (l.scope_id,l.invocation_id,l.account_id,l.kind)=(u.scope_id,u.invocation_id,u.account_id,'settlement')
    WHERE (c.scope_id,c.goal_id)=($1,$2)`, [scopeKey(path.scope), path.goalId]))).rows,
  [{ request_id: successor.requestId, outcome: 'succeeded', cost: 'cli_without_bill' }]);
  const terminal = () => cli('finalize', ...args.slice(0, 3));
  const completed = await terminal();
  if (z.object({ status: z.literal('completed') }).safeParse(completed).success === false) {
    // Diagnostic only: record the lifecycle evidence that finalize read. Each list mirrors one clause of the worker's proof.
    const keys = [scopeKey(path.scope), path.goalId];
    const rows = async (statement: string) => (await withConnection(fixture.admin, sql => sql.query(statement, keys))).rows;
    const pick = (table: string, fields: string[], extra = '') => rows(`SELECT ${fields.map(field =>
      `to_jsonb(t)->'${field}' AS ${field}`).join(',')} FROM v2.${table} t WHERE (t.scope_id,t.goal_id)=($1,$2)${extra}`);
    const state = async () => ({ completed,
      head: await pick('goal_heads', ['plan_id', 'scope_epoch', 'sequence', 'workflow_sequence', 'workflow_phase', 'intake_digest',
        'workflow_fenced', 'workflow_terminal_pending', 'recovery_readback', 'workflow_needs_reconciliation', 'admission_open']),
      claims: await pick('scheduler_claims', ['request_id', 'plan_id', 'approval_id', 'disposition', 'run_id', 'attempt_id',
        'lease_id', 'lease_epoch', 'session_id', 'worktree_id', 'verified_stop_digest', 'completion']),
      leases: await pick('leases', ['lease_id', 'epoch', 'state']),
      executions: await rows(`SELECT run_id,body->>'state' AS state,body->>'invocationId' AS invocation,body->>'sessionId' AS session,
        body->>'leaseEpoch' AS lease_epoch,body#>>'{isolation,leaseId}' AS lease_id,body#>>'{isolation,worktreeId}' AS worktree,
        exit_receipt->>'digest' AS receipt FROM v2.executions WHERE (scope_id,goal_id)=($1,$2)`),
      attestations: (await withConnection(fixture.admin, sql => sql.query(`SELECT environment_id,request_id,attempt_id,receipt_digest
        FROM v2.g5_readback_attestations WHERE scope_id=$1`, [keys[0]]))).rows,
      deliveries: await rows(`SELECT d.run_id,d.attempt_id,(SELECT array_agg(r.status ORDER BY r.sequence) FROM v2.effect_receipts r
        WHERE (r.scope_id,r.goal_id,r.attempt_id)=(d.scope_id,d.goal_id,d.attempt_id)) AS receipts
        FROM v2.delivery_attempts d WHERE (d.scope_id,d.goal_id)=($1,$2)`),
      usage: await rows(`SELECT u.invocation_id,u.body->>'agentRole' AS role,u.run_id,
        (SELECT jsonb_agg(jsonb_build_array(l.kind,l.body->>'outcome',l.body#>>'{cost,kind}')) FROM v2.usage_ledger l
          WHERE (l.scope_id,l.invocation_id,l.account_id)=(u.scope_id,u.invocation_id,u.account_id)) AS ledger
        FROM v2.usage_reservations u WHERE (u.scope_id,u.goal_id)=($1,$2)`),
      segments: await pick('reasoning_segments', ['sequence', 'status']),
      critics: await pick('pilot_critic_turns', ['slot', 'attempt', 'lease_closed']),
      quarantines: await pick('g5_publish_quarantines', ['task_id', 'action_id']),
    });
    t.diagnostic('finalize not completed: ' + JSON.stringify(await state().catch((error: unknown) => ({ completed, error: String(error) }))));
  }
  assert.partialDeepStrictEqual(completed, { status: 'completed' });
  assert.deepEqual(await terminal(), completed);
}
