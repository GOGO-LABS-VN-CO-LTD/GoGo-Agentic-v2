import assert from 'node:assert/strict';
import { syncBuiltinESMExports } from 'node:module';
import { chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { ContextCollector } from '../../src/context/collection.ts';
import type { Collected } from '../../src/context/collection.ts';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import '../../src/entry/g5-pilot-planning-services.ts';
import { pilotPlanningServices } from '../../src/entry/g5-pilot-dispatch-config.ts';
import type { PilotPlanningHost } from '../../src/entry/g5-pilot-dispatch-config.ts';
import { composePilotPlanning, createPilotPlanning, parsePilotDraft, pilotBriefEvidence, readPilotOpenRouterKey,
  requirePilotCandidate } from '../../src/entry/g5-pilot-planning.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { launcherTool, pilotBudgetDigest } from '../../src/reasoning/routes.ts';
import { pilotAdmissionKeys, pilotExecutionProbeIO, pilotPlanningHostIO } from '../fixtures/g5-planning-host.ts';
import { authenticate, gogo, grant, hash, owner, planAuthority, planPath, start, end, worker } from '../contracts/fixtures.ts';

void test('pilot draft parser rejects additional properties and alternative plans', () => {
  const { plan } = planAuthority();
  const task = plan.tasks[0]!;
  const reply = { alternatives: [], candidate: {
    interpretation: 'Deliver the bounded proof', estimate: { minutes: 1, costMicrodollars: 0 },
    risk: 'low', riskNotes: [], ownerQuestions: [], evidence: plan.evidence,
    claims: [{ kind: 'verified_fact', statement: 'Proof required', quote: 'Proof required', citation: plan.evidence[0] }],
    tasks: [{ taskId: task.path.taskId, title: task.title, repositoryId: task.repositoryId, risk: 'low',
      dependencies: [], allowedPaths: task.allowedPaths, commands: [], checks: ['proof'], actions: [],
      evidence: plan.evidence, produces: [], consumes: [] }],
  } };
  assert.deepEqual(parsePilotDraft(reply), reply);
  assert.throws(() => parsePilotDraft({ ...reply, extra: true }), /invalid_planner_output/u);
  assert.throws(() => parsePilotDraft({ ...reply, alternatives: [{ planId: 'other', reason: 'Other', draft: reply.candidate }] }),
    /invalid_planner_output/u);
});

void test('pilot envelope rejects changes to command argv, DoD, actions, scope and check bindings', () => {
  const { plan } = planAuthority();
  const envelope = { plan, task: plan.tasks[0]!, checks: plan.planning.checks, installationId: plan.planning.repositories[0]!.installationId };
  const artifact = (input = plan) => {
    const canonicalBytes = planBytes(input);
    return { plan: input, canonicalBytes, digest: sha256(canonicalBytes) };
  };
  assert.equal(requirePilotCandidate(artifact(), envelope).digest, sha256(planBytes(plan)));
  const mutations: ((copy: typeof plan) => void)[] = [
    copy => { copy.tasks[0]!.commands[0]!.argv.push('extra'); },
    copy => { copy.tasks[0]!.dod[0]!.assertion = 'Different requirement'; },
    copy => { copy.tasks[0]!.allowedActions = []; },
    copy => { copy.scopeEpoch++; },
    copy => { copy.path.goalId = 'another-run'; },
    copy => { copy.tasks[0]!.baseRevision = 'different-base'; },
    copy => { copy.tasks[0]!.repositoryId = 'wrong-repository'; },
    copy => { copy.tasks[0]!.allowedPaths = ['extra-file']; },
    copy => { copy.planning.repositories[0]!.installationId = 'different-installation'; },
    copy => { copy.planning.checks[0]!.bindings[0]!.commandId = 'other'; },
  ];
  for (const mutate of mutations) {
    const changed = structuredClone(plan);
    mutate(changed);
    assert.throws(() => requirePilotCandidate(artifact(changed), envelope));
  }
});

void test('pilot candidate requires the exact canonical bytes and their digest', () => {
  const { plan } = planAuthority();
  const envelope = { plan, task: plan.tasks[0]!, checks: plan.planning.checks, installationId: plan.planning.repositories[0]!.installationId };
  const canonicalBytes = planBytes(plan);
  assert.throws(() => requirePilotCandidate({ plan, canonicalBytes: canonicalBytes + '\n', digest: sha256(canonicalBytes + '\n') },
    envelope), /invalid_candidate_digest/u);
  assert.throws(() => requirePilotCandidate({ plan, canonicalBytes, digest: sha256('different output') }, envelope),
    /invalid_candidate_digest/u);
});

void test('Owner reviews the pinned planner grants without resolving a caller model grant', async () => {
  const direct = (grantId: string, kind: 'brain' | 'tool' | 'agent', resourceId: string, purpose: string, action: string) => {
    const pinned = grant(worker, { version: 1, capabilityId: resourceId, purpose, action,
      resource: { scope: gogo, kind, resourceId }, exportAllowed: kind !== 'agent' }, grantId);
    assert.equal(pinned.kind, 'direct');
    return pinned satisfies Extract<Grant, { kind: 'direct' }>;
  };
  const modelGrant = direct('planner', 'tool', launcherTool('openrouter').manifestId, 'reason', 'read');
  const evidenceRead = direct('brief-read', 'brain', 'g5-pilot-planning', 'reason', 'read');
  const evidenceExport = direct('brief-export', 'brain', 'g5-pilot-planning', 'verify', 'export');
  const builder = direct('builder', 'agent', 'agent', 'execution', 'use');
  const checked: unknown[] = [];
  const pins: unknown[] = [];
  const revoked = new Set<unknown>();
  let historical: Record<string, unknown> = {};
  const sql: Sql = { query(statement, args) {
    const rows = statement.includes('reasoning_windows')
      ? [{ window_id: args?.[1], starts_at: new Date(start), ends_at: new Date(end), max_calls: 1, openrouter_cap_micros: 425984, lane: 'g3', ...historical }]
      : statement.includes('control_grant') ? [{ allowed: !revoked.has(args?.[1]) }]
      : statement.includes('tool_manifests') ? [{ digest: hash }] : assert.fail(statement);
    if (statement.includes('control_grant')) checked.push(args?.[1]);
    if (statement.includes('tool_manifests')) pins.push(args?.[2]);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const context = authenticate('owner');
  const host: PilotPlanningHost = {
    scope: gogo, environmentId: 'dev', plan: planPath, builderGrants: [builder],
    plannerGrants: { 'effect.preplan_read': modelGrant, 'evidence.read': evidenceRead, 'evidence.export': evidenceExport },
    brief: { runId: 'pilot', content: 'pilot\n', file: 'g5-proof.txt', baseSha: 'b'.repeat(40), repositoryId: 'repo',
      createdAt: start, expiresAt: end, owner },
    briefCurrent: () => Promise.resolve(true), approvalCurrent: () => Promise.resolve(true),
    grant: () => assert.fail('Owner review resolved a caller grant'),
    principal(caller) {
      assert.equal(caller, context);
      return {
        broker: { run: (_caller, request, work) => {
          assert.deepEqual(request, { purpose: 'command', action: 'read' });
          return work(sql);
        } },
        gate: {} as ReturnType<PilotPlanningHost['principal']>['gate'],
      };
    },
  };
  const planning = (window?: string) => createPilotPlanning(host, {
    artifactPool: { connect: () => assert.fail('artifact access'), end: () => Promise.resolve() },
    encryption: new ArtifactEncryption(() => assert.fail('decryption')), keyId: 'pilot-key', ...(window && { window }),
    costCenterId: 'pilot', billingAccountId: 'pilot', skillDigest: hash, credentialFile: '/unused',
    forbiddenCredentialRoots: [], enabled: () => Promise.resolve(true), effectiveConfig: () => Promise.resolve({}),
  });
  await assert.rejects(async () => planning('another-window').authority.resolvePlanDigests(context, planPath),
    { message: 'pilot_window_binding' });
  assert.deepEqual(checked, []);
  assert.deepEqual(pins, []);
  const { authority } = planning();
  const binding = await authority.resolvePlanDigests(context, planPath);
  const artifact = pilotBriefEvidence(planPath, host.brief);
  assert.equal(binding.effectiveConfigDigest, canonicalDigest({
    registered: hash, config: {}, environmentId: host.environmentId, brief: host.brief,
    evidence: artifact.evidence, origin: artifact.origin, skillDigest: hash,
    authorModel: { provider: 'openrouter', model: 'openai/gpt-6.2-astra', family: 'gpt' },
    criticModel: { provider: 'claude', model: 'claude-fable-5-2', family: 'claude' },
  }));
  assert.deepEqual(pins, [launcherTool('openrouter', 'run-' + canonicalDigest(host.brief.runId)).manifestVersion]);
  assert.equal(binding.grantSnapshotDigest, canonicalDigest([builder, modelGrant, evidenceRead, evidenceExport]));
  assert.deepEqual(checked, [builder.grantId, modelGrant.grantId, evidenceRead.grantId, evidenceExport.grantId]);
  revoked.add(builder.grantId);
  await assert.rejects(authority.resolvePlanDigests(context, planPath), /grant_unavailable/u);
  // Captured from the base caller before changing the default.
  const legacyDigest = '971c4bf0fdbe95c8db8ffda9c57c4152ec4609efb5aa71c02390580c2b5aceec';
  assert.equal(binding.effectiveConfigDigest, legacyDigest);
  const legacy = { ...planAuthority().plan, path: planPath,
    effectiveConfigDigest: legacyDigest, budgetPolicyDigest: binding.budgetPolicyDigest,
    pinnedModels: [
      { provider: 'openrouter', model: 'openai/gpt-6.2-astra', family: 'gpt' },
      { provider: 'claude', model: 'claude-fable-5-2', family: 'claude' },
    ] };
  const oldBytes = planBytes(legacy);
  historical = { historical_digest: legacy.budgetPolicyDigest, historical_plan: legacy,
    historical_plan_bytes: oldBytes, historical_plan_digest: planDigest(legacy) };
  checked.length = 0;
  const renewed = await authority.resolveRenewalDigests!(context, planPath);
  assert.deepEqual(renewed, { effectiveConfigDigest: legacyDigest,
    grantSnapshotDigest: binding.grantSnapshotDigest, budgetPolicyDigest: binding.budgetPolicyDigest });
  assert.deepEqual(checked, []);
  revoked.delete(builder.grantId);
  revoked.add(modelGrant.grantId);
  await assert.rejects(authority.resolvePlanDigests(context, planPath), /pilot_planning_grant/u);
  assert.equal(planBytes(legacy), oldBytes);
  historical.historical_plan_bytes = oldBytes + '\n';
  await assert.rejects(authority.resolveRenewalDigests!(context, planPath), /plan_digest_mismatch/u);
});

void test('committed-run renewal revalidates pinned inputs with the planning gate closed; planning stays gated', async t => {
  const direct = (grantId: string, kind: 'brain' | 'tool' | 'agent', resourceId: string, purpose: string, action: string) => {
    const pinned = grant(worker, { version: 1, capabilityId: resourceId, purpose, action,
      resource: { scope: gogo, kind, resourceId }, exportAllowed: kind !== 'agent' }, grantId);
    assert.equal(pinned.kind, 'direct');
    return pinned satisfies Extract<Grant, { kind: 'direct' }>;
  };
  const runWindow = 'run-' + canonicalDigest('pilot');
  const modelGrant = direct('planner', 'tool', launcherTool('openrouter', runWindow).manifestId, 'reason', 'read');
  const evidenceRead = direct('brief-read', 'brain', 'g5-pilot-planning', 'reason', 'read');
  const evidenceExport = direct('brief-export', 'brain', 'g5-pilot-planning', 'verify', 'export');
  const builder = direct('builder', 'agent', 'agent', 'execution', 'use');
  const statements: string[] = [];
  let historical: Record<string, unknown> = {};
  const sql: Sql = { query(statement, args) {
    statements.push(statement);
    const rows = statement.includes('reasoning_windows')
      ? [{ window_id: args?.[1], starts_at: new Date(start), ends_at: new Date(end), max_calls: 1, openrouter_cap_micros: 425984, lane: 'g3', ...historical }]
      : statement.includes('control_grant') ? [{ allowed: true }]
      : statement.includes('tool_manifests') ? [{ digest: hash }] : assert.fail(statement);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const context = authenticate('owner');
  const host: PilotPlanningHost = {
    scope: gogo, environmentId: 'dev', plan: planPath, builderGrants: [builder],
    plannerGrants: { 'effect.preplan_read': modelGrant, 'evidence.read': evidenceRead, 'evidence.export': evidenceExport },
    brief: { runId: 'pilot', content: 'pilot\n', file: 'g5-proof.txt', baseSha: 'b'.repeat(40), repositoryId: 'repo',
      createdAt: start, expiresAt: end, owner },
    briefCurrent: () => Promise.resolve(true), approvalCurrent: () => Promise.resolve(true),
    grant: () => assert.fail('renewal resolved a caller grant'),
    principal: () => ({
      broker: { run: (_caller, request, work) => {
        assert.deepEqual(request, { purpose: 'command', action: 'read' });
        return work(sql);
      } },
      gate: {} as ReturnType<PilotPlanningHost['principal']>['gate'],
    }),
  };
  let open = true;
  let gateReads = 0;
  const { authority, planCandidate } = createPilotPlanning(host, {
    artifactPool: { connect: () => assert.fail('artifact access'), end: () => Promise.resolve() },
    encryption: new ArtifactEncryption(() => assert.fail('decryption')), keyId: 'pilot-key',
    costCenterId: 'pilot', billingAccountId: 'pilot', skillDigest: hash, credentialFile: '/unused',
    forbiddenCredentialRoots: [], enabled: () => { gateReads++; return Promise.resolve(open); },
    effectiveConfig: () => Promise.resolve({}),
  });
  // Pin the Owner-approved plan from an open-gate planning read, as the committed decision did.
  const pinned = await authority.resolvePlanDigests(context, planPath);
  const legacy = { ...planAuthority().plan, path: planPath, effectiveConfigDigest: pinned.effectiveConfigDigest,
    budgetPolicyDigest: pinned.budgetPolicyDigest, grantSnapshotDigest: pinned.grantSnapshotDigest,
    pinnedModels: [
      { provider: 'openrouter', model: 'openai/gpt-6.2-astra', family: 'gpt' },
      { provider: 'claude', model: 'claude-fable-5-2', family: 'claude' },
    ] };
  historical = { historical_digest: legacy.budgetPolicyDigest, historical_plan: legacy,
    historical_plan_bytes: planBytes(legacy), historical_plan_digest: planDigest(legacy) };

  open = false;
  gateReads = 0;
  statements.length = 0;
  // (a) Renewal of the committed decision does not need planning authority, and does not read the gate.
  assert.deepEqual(await authority.resolveRenewalDigests!(context, planPath), {
    effectiveConfigDigest: pinned.effectiveConfigDigest, grantSnapshotDigest: pinned.grantSnapshotDigest,
    budgetPolicyDigest: pinned.budgetPolicyDigest });
  assert.equal(gateReads, 0);
  assert.ok(statements.length > 0);
  assert.ok(statements.every(statement => !/reserve_g3|usage_reservations|usage_ledger|pilot_planner_turns|control_grant/u.test(statement)),
    statements.join('\n'));

  // (b) With the same closed gate, planning and model start are still refused before any database read.
  statements.length = 0;
  await assert.rejects(authority.resolvePlanDigests(context, planPath), { message: 'pilot_planning_disabled' });
  const { plan } = planAuthority();
  await assert.rejects(planCandidate(context, {
    envelope: { plan: { ...plan, path: planPath }, task: plan.tasks[0]!, checks: plan.planning.checks, installationId: 'fixture-install' },
    revision: plan.revision, signal: t.signal, workflowFence: () => Promise.resolve('match'),
  }), { message: 'pilot_planning_disabled' });
  assert.deepEqual(statements, []);

  // (c) Every other renewal binding still applies while the gate is closed.
  const telegram = { ...context, channel: 'gogo_telegram' } as unknown as typeof context;
  for (const [caller, requested] of [
    [authenticate('worker'), planPath],
    [telegram, planPath],
    [context, { ...planPath, planId: 'another-plan' }],
    [context, { ...planPath, goalId: 'another-goal' }],
  ] as const) {
    await assert.rejects(authority.resolveRenewalDigests!(caller, requested), { message: 'pilot_plan_binding' });
  }
  historical.historical_plan_bytes = planBytes(legacy) + '\n';
  await assert.rejects(authority.resolveRenewalDigests!(context, planPath), /plan_digest_mismatch/u);
  assert.equal(gateReads, 2);
});

void test('#380 planner passes the predecessor envelope through launcher recheck for an authorized successor', async t => {
  const context = authenticate('owner');
  const { plan } = planAuthority();
  const task = { ...plan.tasks[0]!, allowedPaths: ['g5-proof.txt'] };
  const brief = { runId: 'pilot', content: 'pilot\n', file: 'g5-proof.txt' as const,
    baseSha: task.baseRevision, repositoryId: task.repositoryId, createdAt: start, expiresAt: end, owner };
  const artifact = pilotBriefEvidence(plan.path, brief);
  const collected: Collected = { ref: artifact.evidence.ref, bytes: artifact.bytes, provenance: {
    ref: artifact.evidence.ref, origin: artifact.origin, collector: 'fixture', collectedAt: start, freshUntil: end,
    corpusRevision: 'fixture', brainAclRevision: hash, contentDigest: artifact.evidence.ref.digest,
    lineage: [], ownershipRoot: { version: 1, kind: 'organization', organizationId: 'gogo' }, brain: artifact.evidence.brain,
  } };
  const collect: ContextCollector['use'] = async (_context, _path, _items, _stage, signal, consume) =>
    consume([collected], signal);
  t.mock.method(ContextCollector.prototype, 'use', collect);

  const window = (window_id: string, starts_at: Date, ends_at: Date) =>
    ({ window_id, starts_at, ends_at, max_calls: 7, openrouter_cap_micros: 675_984, lane: 'g3' as const });
  const predecessor = window('run-' + canonicalDigest(brief.runId), new Date(start), new Date(end));
  const successor = window('bw-' + hash, new Date(end), new Date(Date.parse(end) + 60_000));
  const historical = pilotBudgetDigest(predecessor, 'pilot', 'pilot');
  const approvedPlan = { ...plan, budgetPolicyDigest: historical, pinnedModels: [...plan.pinnedModels,
    { provider: 'claude', model: 'claude-fable-5-2', family: 'claude' }] };
  const authorityRow = { historical_digest: historical, historical_plan: approvedPlan,
    historical_plan_digest: planDigest(approvedPlan), historical_plan_bytes: planBytes(approvedPlan) };
  const successorTool = launcherTool('openrouter', successor.window_id);
  const capability = { version: 1 as const, capabilityId: successorTool.capabilityId, purpose: 'reason', action: 'read',
    resource: { scope: gogo, kind: 'tool' as const, resourceId: successorTool.manifestId }, exportAllowed: true };
  const { manifestId, manifestVersion, argumentSchemaVersion, destination } = successorTool;
  const successorManifest = { manifestId, manifestVersion, argumentSchemaVersion, destination,
    version: 1, enabled: true, approvalClass: 'read_only', secretRef: '/fixtures/pilot', workspace: gogo,
    rateScopeId: successor.window_id, budgetScopeId: successor.window_id, capability,
  };
  const predecessorManifest = { ...successorManifest, manifestVersion: launcherTool('openrouter', predecessor.window_id).manifestVersion,
    rateScopeId: predecessor.window_id, budgetScopeId: predecessor.window_id };
  const direct = (value: Grant) => {
    assert.equal(value.kind, 'direct');
    return value;
  };
  const builder = direct(grant(worker, { ...capability, resource: { scope: gogo, kind: 'agent', resourceId: 'builder' } }, 'builder'));
  const modelGrant = direct(grant(worker, capability, 'planner'));
  const evidenceRead = direct(grant(worker, { ...capability,
    resource: { scope: gogo, kind: 'brain', resourceId: artifact.evidence.brain } }, 'brief-read'));
  const evidenceExport = direct(grant(worker, { ...evidenceRead.capability, purpose: 'verify', action: 'export' }, 'brief-export'));
  let issued = false;
  let capRef = historical;
  let planId: string | null = null;
  let envelopeRow: Record<string, unknown> = {};
  let invocation: unknown;
  const reserved: unknown[] = [];
  const sql: Sql = { query(statement, args) {
    let rows: Record<string, unknown>[] = [];
    if (statement.includes('reasoning_windows')) {
      rows = [{ ...predecessor, generation: 0, account_id: 'pilot', cost_center_id: 'pilot', ...authorityRow }];
      if (issued) rows.unshift({ ...successor, generation: 1, authorized_cap_ref: capRef,
        account_id: 'pilot', cost_center_id: 'pilot', ...authorityRow });
    }
    else if (statement.includes('control_grant')) rows = [{ allowed: true }];
    else if (statement.includes('tool_manifests')) rows = args?.[2] === successorTool.manifestVersion
      ? [{ body: successorManifest, digest: canonicalDigest(successorManifest) }] : [{ body: predecessorManifest, digest: canonicalDigest(predecessorManifest) }];
    else if (statement.includes('INSERT INTO v2.pilot_planning_envelopes')) {
      envelopeRow = { revision: args?.[4], envelope_digest: args?.[5], manifest_digest: args?.[6] };
    } else if (statement.includes('FROM v2.pilot_planning_envelopes')) rows = [envelopeRow];
    else if (statement.includes('FROM v2.goal_heads')) rows = [{
      revision: plan.revision, sequence: plan.revision, scope_epoch: plan.scopeEpoch, plan_id: planId, admission_open: false,
      workflow_phase: 'intake', workflow_sequence: plan.revision, workflow_key: workflowKey('dev', plan.path),
      workflow_lineage: '11111111-1111-4111-8111-111111111111', workflow_token: hash,
    }];
    else if (statement.includes('FROM v2.outbox')) rows = [{ deadline: new Date(Date.now() + 60_000) }];
    else if (statement.includes('FROM v2.pilot_planner_turns')) rows = [];
    else if (statement.includes('clock_timestamp')) rows = [{ now: new Date() }];
    else if (statement.includes('INSERT INTO v2.usage_reservations')) invocation = args?.[8];
    else if (statement.includes('SELECT body FROM v2.usage_reservations')) rows = [{ body: invocation }];
    else if (statement.includes('INSERT INTO v2.usage_ledger')) return Promise.resolve({ rows, rowCount: 1 });
    else if (statement.includes('v2.reserve_g3')) {
      reserved.push(args?.[0]);
      // Stop at the reservation boundary. PostgreSQL run residuals are covered by C07.
      rows = [{ allowed: false }];
    } else assert.fail(statement);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const stop = () => assert.fail('unexpected authorization after reservation');
  const planning = composePilotPlanning({
    scope: gogo, environmentId: 'dev', plan: plan.path, brief, builderGrants: [builder],
    plannerGrants: { 'effect.preplan_read': modelGrant, 'evidence.read': evidenceRead, 'evidence.export': evidenceExport },
    briefCurrent: () => Promise.resolve(true), approvalCurrent: () => Promise.resolve(true),
    grant: () => Promise.resolve(undefined),
    principal: () => ({ broker: { run: (_caller, _request, work) => work(sql) },
      gate: { authorize: stop, authorizeIn: stop, checkIn: stop, withAuthorizedIn: stop, requireAuthorizedOperation: stop } }),
  }, {
    artifactPool: { connect: stop, end: stop }, encryption: new ArtifactEncryption(stop), keyId: 'pilot-key',
    costCenterId: 'pilot', billingAccountId: 'pilot', skillDigest: hash, window: successor.window_id,
    enabled: () => Promise.resolve(true), effectiveConfig: selected => Promise.resolve({ selected }),
  }, () => Promise.resolve(stop));
  const digests = await planning.authority.resolveRenewalDigests!(context, plan.path);
  assert.equal(digests.budgetPolicyDigest, historical);
  issued = true;
  const launch = () => planning.planCandidate(context, {
    envelope: { plan: { ...plan, ...digests }, task, checks: plan.planning.checks, installationId: 'fixture-install' },
    revision: plan.revision, signal: t.signal, workflowFence: () => Promise.resolve('match'),
  });
  await assert.rejects(launch(), /pilot_planner/u);
  assert.deepEqual(reserved, [successor.window_id]);
  await t.test('M-2 validateCandidate retries silence before denying a moved fence', async () => {
    const candidate = { ...plan, ...digests, tasks: [task] };
    let queries = 0;
    await assert.rejects(planning.validateCandidate(context, {
      envelope: { plan: candidate, task, checks: plan.planning.checks, installationId: plan.planning.repositories[0]!.installationId },
      revision: plan.revision, signal: t.signal, projectionDeadline: performance.now() + 1000,
      workflowFence: () => Promise.resolve(++queries === 1 ? 'indeterminate' : 'moved'),
    }, { plan: candidate, canonicalBytes: planBytes(candidate), digest: planDigest(candidate) }), /pilot_planning_fence/u);
    assert.equal(queries, 2);
  });
  successorManifest.secretRef = '/fixtures/rotated';
  const denied = await launch().catch((error: unknown) => error);
  assert.deepEqual(reserved, [successor.window_id]);
  assert.ok(denied instanceof Error && denied.message === 'pilot_planner_manifest');
  successorManifest.secretRef = predecessorManifest.secretRef;
  planId = plan.path.planId;
  await assert.rejects(launch(), /pilot_planning_fence/u);
  planId = null;
  capRef = 'b'.repeat(64);
  await assert.rejects(launch(), /plan_authority/u);
  assert.deepEqual(reserved, [successor.window_id]);
});

void test('planner credential requires private directory, private file and the same non-symlink path', async t => {
  const directory = await realpath(await mkdtemp(join(tmpdir(), 'pilot-key-')));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const key = join(directory, 'key');
  const alias = join(directory, 'alias');
  const canary = 'fixture-private-key';
  await writeFile(key, canary + '\n', { mode: 0o600 });
  assert.equal(await readPilotOpenRouterKey(key, []), canary);
  await assert.rejects(readPilotOpenRouterKey(key, [directory]), /planner_credential/u);
  await symlink(key, alias);
  await assert.rejects(readPilotOpenRouterKey(alias, []), /planner_credential/u);
  await chmod(key, 0o644);
  await assert.rejects(readPilotOpenRouterKey(key, []), /planner_credential/u);
  const publicDirectory = join(directory, 'public');
  await mkdir(publicDirectory);
  await chmod(publicDirectory, 0o755);
  const publicKey = join(publicDirectory, 'key');
  await writeFile(publicKey, canary, { mode: 0o600 });
  await assert.rejects(readPilotOpenRouterKey(publicKey, []), /planner_credential/u);
});

void test('#365 F-03 admission fixture credentials survive the root-owned gate ancestors', async t => {
  const home = await realpath(await mkdtemp(join(tmpdir(), 'g5-admission-keys-')));
  t.after(() => rm(home, { recursive: true, force: true }));
  const gateDirectory = join(home, 'gate');
  await mkdir(gateDirectory, { mode: 0o700 });
  const keys = await pilotAdmissionKeys(home);
  pilotPlanningHostIO(t.mock, join(gateDirectory, 'switch'), home);
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  assert.equal(await readPilotOpenRouterKey(keys.openrouter, []), 'pilot_credential');
  assert.equal(await readPilotOpenRouterKey(keys.artifact, []), Buffer.alloc(32, 71).toString('base64url'));
});

void test('#365 F-01 production planning requires live execution daemon readback before ordered admission', async t => {
  const directory = await realpath(await mkdtemp(join(tmpdir(), 'g5-route-')));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const gateDirectory = join(directory, 'operator');
  await mkdir(gateDirectory);
  const gate = join(gateDirectory, 'gate');
  await writeFile(gate, 'open');
  pilotPlanningHostIO(t.mock, gate);
  let liveDaemon: string | undefined = 'execution';
  pilotExecutionProbeIO(t.mock, () => liveDaemon);
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });

  const env = {
    G5_PILOT_GATE_FILE: gate, G5_PILOT_OPENROUTER_KEY: gate, G5_PILOT_CLAUDE_TOKEN: gate,
    G5_PILOT_ARTIFACT_KEY: gate, G5_PILOT_ARTIFACT_KEY_ID: 'pilot-key', G5_PILOT_WINDOW: 'run-' + canonicalDigest('pilot'),
    G5_PILOT_COST_CENTER: 'pilot', G5_PILOT_BILLING_ACCOUNT: 'pilot', G5_PILOT_CRITIC_SKILL: hash,
    G5_PILOT_COLIMA_BINARY: process.execPath, G5_PILOT_DOCKER_BINARY: process.execPath,
    G5_PILOT_CRITIC_DAEMON: 'critic', G5_DAEMON_ID: 'execution',
    G5_PILOT_CRITIC_IMAGE: 'sha256:' + hash, G5_PILOT_EGRESS_IMAGE: 'sha256:' + hash,
    G5_PILOT_EGRESS_PREFIX: 'pilot',
  };
  const previous = Object.fromEntries(Object.keys(env).map(key => [key, process.env[key]]));
  Object.assign(process.env, env);
  t.after(() => {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });

  const workspace = join(directory, 'workspace');
  await mkdir(workspace);
  const { plan } = planAuthority();
  const approval = { version: 1, canonicalizationVersion: 1, path: plan.path, taskId: null, approvalId: 'pilot-approval',
    commandId: 'approve', decidedAt: start, authorization: { grantId: 'approval', revision: 1, revokeEpoch: 0 },
    owner, decision: 'approve', planDigest: planDigest(plan), scopeEpoch: plan.scopeEpoch, planRevision: plan.revision,
    effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest } as const;
  const route = { environmentId: 'dev', path: plan.path, planDigest: approval.planDigest,
    scopeEpoch: plan.scopeEpoch, taskId: plan.tasks[0]!.path.taskId, daemonId: 'execution', busy: false };
  let snapshot: typeof route | undefined = route;
  let committed = true;
  let routeError = false;
  const host = {
    scope: gogo, environmentId: 'dev', plan: plan.path, builderGrants: [],
    plannerGrants: { 'effect.preplan_read': undefined, 'evidence.read': undefined, 'evidence.export': undefined },
    brief: { runId: 'pilot', content: 'pilot\n', file: 'g5-proof.txt', baseSha: 'b'.repeat(40),
      repositoryId: plan.tasks[0]!.repositoryId, createdAt: start, expiresAt: end, owner: approval.owner },
    briefCurrent: () => Promise.resolve(true), approvalCurrent: () => Promise.resolve(committed),
    grant: () => assert.fail('unexpected grant lookup'), principal: () => assert.fail('unexpected principal lookup'),
    custody: { tenantRoot: workspace, worktreeRoot: workspace, repository: workspace,
      provision: () => Promise.resolve({ connect: () => assert.fail('artifact access'), end: () => Promise.resolve() }),
      notify: () => assert.fail('unexpected notice') },
    readExecutionRoute: () => routeError ? Promise.reject(new Error('scheduler readback unavailable')) : Promise.resolve(snapshot),
  } satisfies PilotPlanningHost & { readExecutionRoute(): Promise<typeof snapshot> };
  const { authority } = await pilotPlanningServices(host);
  const read = () => authority.reviewExecution(plan.path, plan, approval);
  assert.equal(await read(), 'eligible');
  liveDaemon = undefined;
  assert.equal(await read(), 'blocked');
  assert.equal(await authority.reviewExecutionAtDecision?.(plan.path, plan, approval), 'blocked');
  liveDaemon = 'other-daemon';
  assert.equal(await read(), 'blocked');
  liveDaemon = 'execution';
  snapshot = { ...route, busy: true };
  assert.equal(await read(), 'queued');
  snapshot = undefined;
  assert.equal(await read(), 'blocked');
  for (const mismatch of [{ planDigest: hash }, { daemonId: 'critic' }]) {
    snapshot = { ...route, ...mismatch };
    assert.equal(await read(), 'blocked');
  }
  snapshot = route;
  routeError = true;
  assert.equal(await read(), 'blocked');
  routeError = false;
  committed = false;
  assert.equal(await read(), 'blocked');
  assert.equal(await authority.reviewExecutionAtDecision?.(plan.path, plan, approval), 'eligible');
});
