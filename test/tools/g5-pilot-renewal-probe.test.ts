import assert from 'node:assert/strict';
import childProcess, { execFileSync } from 'node:child_process';
import type { ExecFileSyncOptions } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { mkdir, mkdtemp, realpath, rename, rm, writeFile } from 'node:fs/promises';
import os, { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { Connection } from '@temporalio/client';
import { canonicalDigest, canonicalize, planBytes, planDigest } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { PilotPlanningHost, PlanningGateRead } from '../../src/entry/g5-pilot-dispatch-config.ts';
import { hostOwnerGateIdentity, hostOwnerGateOpen } from '../../src/entry/g5-host-files.ts';
import { createPilotPlanning } from '../../src/entry/g5-pilot-planning.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { renewalPlanBindings } from '../../src/persistence/commands.ts';
import type { ResolveRenewalDigests } from '../../src/persistence/commands.ts';
import { ConnectionBroker, transaction } from '../../src/persistence/postgres.ts';
import type { Connection as PgConnection, Sql } from '../../src/persistence/postgres.ts';
import { launcherTool } from '../../src/reasoning/routes.ts';
import { PilotBlocked } from '../../tools/g5-pilot-dispatch.ts';
import { authenticate, gogo, grant, hash, owner, planAuthority, planPath, start, end, worker } from '../contracts/fixtures.ts';
import { pilotPlanningHostIO } from '../fixtures/g5-planning-host.ts';
import { agent, approval, fixture, path, plan, probeSnapshot, ref, repo } from './g5-pilot-dispatch-fixture.ts';

// #584: a read-only probe of the renewal resolver, run with the candidate release's config before activation.

const blocked = (reason: string) => (error: unknown) => error instanceof PilotBlocked && error.message === reason;
const pinned = { effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
  budgetPolicyDigest: plan.budgetPolicyDigest };
const snapshots: unknown[] = [];
const resolvePinned: ResolveRenewalDigests = (_context, _path, snapshot) => {
  snapshots.push(snapshot);
  return Promise.resolve({ ...pinned });
};
const closed: PlanningGateRead = { closed: true, identity: 'a'.repeat(64) };
const closedGate = () => Promise.resolve(closed);
// Statements that change state, take a row or advisory lock, reserve budget or record a renewal.
const mutation = /\b(?:INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\b|FOR (?:UPDATE|SHARE|NO KEY|KEY)|lock_open_gate|lock_preplan|advisory_lock|record_run_renewal|reserve_|lock_budget|bind_/iu;
const readOnlyBegin = 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY';

void test('#584 renewal probe resolves the committed digests in one read-only snapshot with the planning gate closed', async t => {
  const pilot = fixture(t, 'ordered');
  const temporal = t.mock.method(Connection.prototype, 'ensureConnected', () => assert.fail('the probe touched Temporal'));
  snapshots.length = 0;
  const record = await pilot.probeRenewal({ resolve: resolvePinned, gate: closedGate });
  assert.equal(JSON.stringify(record), canonicalize(1, record), 'printed record is canonical JSON with sorted keys');
  assert.partialDeepStrictEqual(record, {
    probe: 'renewal-resolver', status: 'ok', reasons: [], gateClosed: true, gate: { before: closed, after: closed }, stale: [],
    goalId: path.goalId, planId: path.planId, planDigest: approval.planDigest, approvalId: approval.approvalId,
    scopeEpoch: plan.scopeEpoch, planRevision: plan.revision, budgetLimitRef: plan.budgetPolicyDigest,
    allowedActionsDigest: canonicalDigest(plan.tasks.map(task => task.allowedActions)),
    digests: { pinned, resolved: pinned },
    renewals: { approval: { root: approval.authorization }, agent: { root: ref(agent), tip: ref(agent) },
      repository: { root: ref(repo), tip: ref(repo) } },
  });
  assert.equal(temporal.mock.callCount(), 0);
  // F-01/F-02: the control transaction is read-only, and the Owner resolver imports the snapshot it exported.
  assert.deepEqual(pilot.probeRequests(), [{ purpose: 'command', action: 'read', readOnly: true }]);
  assert.deepEqual(snapshots, [{ importSnapshot: probeSnapshot }]);
  const log = pilot.sqlLog();
  assert.equal(log[0], 'SELECT pg_export_snapshot() AS id', 'the snapshot is exported before any binding is read');
  assert.ok(log.some(statement => statement.includes('v2.run_renewal_tip')), log.join('\n'));
  assert.deepEqual(log.filter(statement => mutation.test(statement)), []);
});

void test('#584 renewal probe reports a stale digest by name and exits nonzero, as renew would refuse it', async t => {
  const pilot = fixture(t, 'ordered');
  const changed = { ...pinned, effectiveConfigDigest: 'c'.repeat(64) };
  const record = await pilot.probeRenewal({ resolve: () => Promise.resolve(changed), gate: closedGate });
  assert.partialDeepStrictEqual(record, { status: 'denied', reasons: ['stale_plan_binding:effectiveConfigDigest'],
    stale: ['effectiveConfigDigest'], gateClosed: true, digests: { pinned, resolved: changed } });
  assert.equal(JSON.stringify(record), canonicalize(1, record));
});

void test('#584 renewal probe requires the same closed planning gate before and after its reads', async t => {
  const pilot = fixture(t, 'ordered');
  const open = { closed: false, identity: closed.identity };
  assert.partialDeepStrictEqual(await pilot.probeRenewal({ resolve: resolvePinned, gate: () => Promise.resolve(open) }),
    { status: 'denied', reasons: ['planning_gate_not_closed'], gateClosed: false, stale: [] });
  // Closed both times, but a different file or different bytes in between: not proven closed through the window.
  const reads = [closed, { closed: true, identity: 'b'.repeat(64) }];
  assert.partialDeepStrictEqual(await pilot.probeRenewal({ resolve: resolvePinned, gate: () => Promise.resolve(reads.shift()!) }),
    { status: 'denied', reasons: ['planning_gate_changed'], gateClosed: true });
  const flips = [closed, open];
  assert.partialDeepStrictEqual(await pilot.probeRenewal({ resolve: resolvePinned, gate: () => Promise.resolve(flips.shift()!) }),
    { status: 'denied', reasons: ['planning_gate_not_closed'], gateClosed: false, gate: { before: closed, after: open } });
  await assert.rejects(pilot.probeRenewal({ resolve: resolvePinned, gate: () => Promise.reject(new Error('custody')) }),
    blocked('planning_gate_reader'));
  await assert.rejects(pilot.probeRenewal({ resolve: resolvePinned }), blocked('planning_gate_reader'));
});

void test('#584 renewal probe fails closed without the renewal resolver or renewal admission', async t => {
  const pilot = fixture(t, 'ordered');
  // The fixture's planning resolver fails the test if called: the probe never falls back to it.
  await assert.rejects(pilot.probeRenewal({ gate: closedGate }), blocked('renewal_authority_unavailable'));
  await assert.rejects(pilot.probeRenewal({ resolve: resolvePinned, gate: closedGate, fenced: true }),
    blocked('renewal_admission'));
  await assert.rejects(pilot.probeRenewal({ resolve: () => Promise.reject(new Error('resolver')), gate: closedGate }));
});

void test('#584 F-04 renew-probe CLI: canonical stdout, release, exit 0/1, and only read-only snapshots without gate locks', async t => {
  const pilot = fixture(t, 'ordered');
  const release = execFileSync('/usr/bin/git', ['rev-parse', '--verify', 'HEAD'], { encoding: 'utf8' }).trim();
  const ok = await pilot.probeCli({ resolve: resolvePinned, gate: closedGate });
  assert.equal(ok.exitCode, 0, ok.stderr);
  const record = JSON.parse(ok.stdout) as Record<string, unknown>;
  assert.equal(ok.stdout, canonicalize(1, record) + '\n', 'stdout is one canonical JSON line');
  assert.partialDeepStrictEqual(record, { probe: 'renewal-resolver', status: 'ok', release, gateClosed: true });
  // Every transaction of the run (principal resolution, readiness, the probe) is a read-only snapshot, and none takes
  // the FOR SHARE gate lock: a writer holding the gate row cannot make the probe wait.
  const begins = ok.statements.filter(statement => /^BEGIN\b/u.test(statement));
  assert.ok(begins.length >= 3, begins.join('\n'));
  assert.deepEqual(begins.filter(statement => statement !== readOnlyBegin), []);
  assert.deepEqual(ok.statements.filter(statement => mutation.test(statement)), []);
  assert.ok(ok.statements.filter(statement => statement.includes("v2.binding('command')")).length >= begins.length,
    'each read-only transaction checks the recovery gate without a lock');

  const denied = await pilot.probeCli({ resolve: resolvePinned, gate: () => Promise.resolve({ ...closed, closed: false }) });
  assert.equal(denied.exitCode, 1);
  assert.partialDeepStrictEqual(JSON.parse(denied.stdout), { status: 'denied', reasons: ['planning_gate_not_closed'], release });
  const failed = await pilot.probeCli({ gate: closedGate });
  assert.equal(failed.exitCode, 1);
  assert.equal(failed.stdout, '');
  assert.equal(failed.stderr, 'BLOCKED renewal_authority_unavailable\n');
});

// #587: the admission ITs present the runtime account (gogo-runtime) to the test CLI, and a TA guest's checkout is owned by
// the supervisor. The probe's release stamp still reads it (safe.directory for the fixture checkout only) and keeps the
// production clean-tree check; without the test pin (production) the same ownership is refused.
void test('#587 probe release stamp under the runtime account on a supervisor-owned checkout', async t => {
  const pilot = fixture(t, 'ordered');
  const release = execFileSync('/usr/bin/git', ['rev-parse', '--verify', 'HEAD'], { encoding: 'utf8' }).trim();
  const git = execFileSync;
  const account = os.userInfo();
  t.mock.method(os, 'userInfo', () => ({ ...account, username: 'gogo-runtime' }));
  // Exercise Git's ownership check on this checkout (the release root) even when the developer owns it.
  const root = await realpath(process.cwd());
  t.mock.method(childProcess, 'execFileSync', (file: string, args: string[], options: ExecFileSyncOptions = {}) =>
    git(file, args, options.cwd !== undefined && resolve(String(options.cwd)) === root ? { ...options, env: { ...options.env,
      GIT_TEST_ASSUME_DIFFERENT_OWNER: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' } } : options));
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  assert.equal(os.userInfo().username, 'gogo-runtime');
  assert.throws(() => childProcess.execFileSync('/usr/bin/git', ['rev-parse', '--verify', 'HEAD'], { cwd: root, stdio: 'ignore' }),
    'control: the owner check refuses the checkout without safe.directory');
  // The runtime account keeps the clean-tree check: a developer tree with tracked edits is refused instead (CI and TA
  // checkouts are clean).
  const dirty = git('/usr/bin/git', ['-c', 'safe.directory=' + root, 'status', '--porcelain', '--untracked-files=no'],
    { cwd: root, encoding: 'utf8' }).trim() !== '';
  const ok = await pilot.probeCli({ resolve: resolvePinned, gate: closedGate });
  if (dirty) {
    assert.deepEqual([ok.exitCode, ok.stdout, ok.stderr], [1, '', 'BLOCKED transition_release\n']);
    return;
  }
  assert.equal(ok.exitCode, 0, ok.stderr);
  assert.partialDeepStrictEqual(JSON.parse(ok.stdout), { probe: 'renewal-resolver', status: 'ok', release });
});

void test('#584 F-01 read-only broker and principal modes: no gate lock, binding checked, default path unchanged', async () => {
  const statements: string[] = [];
  let ready = true;
  const client: PgConnection = { query: (statement: string) => {
    statements.push(statement);
    const rows = statement.includes("v2.binding('command')") || statement.includes('lock_open_gate') ? [{ ready }] : [];
    return Promise.resolve({ rows, rowCount: rows.length });
  }, release() {} };
  await transaction(client, () => Promise.resolve(), { readOnly: true, importSnapshot: probeSnapshot });
  assert.deepEqual(statements, [readOnlyBegin, `SET TRANSACTION SNAPSHOT '${probeSnapshot}'`, 'COMMIT']);
  statements.length = 0;
  await assert.rejects(transaction(client, () => Promise.resolve(), { readOnly: true, importSnapshot: "x'; SELECT 1; --" }),
    { message: 'snapshot_binding' });
  assert.deepEqual(statements, [], 'a malformed snapshot id never reaches the server');
  await transaction(client, () => Promise.resolve());
  await transaction(client, () => Promise.resolve(), true);
  assert.deepEqual(statements, ['BEGIN', 'COMMIT', 'BEGIN ISOLATION LEVEL REPEATABLE READ', 'COMMIT']);

  const broker = new ConnectionBroker({ connect: () => Promise.resolve(client), end: () => Promise.resolve() },
    { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
  const context = authenticate('owner');
  await assert.rejects(broker.run(context, { purpose: 'planning', action: 'read', readOnly: true }, () => Promise.resolve()),
    { message: 'read_only_binding' });
  await assert.rejects(broker.run(context, { purpose: 'command', action: 'read', readOnly: true, preplanCloseIssuance: true },
    () => Promise.resolve()), { message: 'read_only_binding' });
  ready = false;
  statements.length = 0;
  // Settings are bound before the check: v2.binding reads them. A closed gate denies with lock_open_gate's code.
  await assert.rejects(broker.run(context, { purpose: 'command', action: 'read', readOnly: true }, () => Promise.resolve()));
  assert.equal(statements[0], readOnlyBegin);
  assert.equal(statements.some((statement: string) => statement.includes('lock_open_gate')), false);
});

void test('#584 F-03 gate identity uses the same custody checks and changes with the file bytes', async t => {
  const directory = await realpath(await mkdtemp(join(tmpdir(), 'g5-probe-gate-')));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const ancestor = join(directory, 'active');
  const alternate = join(directory, 'standby');
  const saved = join(directory, 'saved');
  await mkdir(join(ancestor, 'operator'), { recursive: true });
  await mkdir(join(alternate, 'operator'), { recursive: true });
  await writeFile(join(alternate, 'operator', 'gate'), 'open');
  const gate = join(ancestor, 'operator', 'gate');
  await writeFile(gate, 'closed\n');
  pilotPlanningHostIO(t.mock, gate);
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  const first = await hostOwnerGateIdentity(gate, [], 'pilot_gate_custody');
  assert.equal(first.state, 'closed');
  assert.match(first.identity, /^[0-9a-f]{64}$/u);
  assert.deepEqual(await hostOwnerGateIdentity(gate, [], 'pilot_gate_custody'), first, 'unchanged file, same identity');
  assert.equal(await hostOwnerGateOpen(gate, [], 'pilot_gate_custody', 'closed'), true);
  await rename(ancestor, saved);
  await rename(alternate, ancestor);
  assert.equal(await hostOwnerGateOpen(gate, [], 'pilot_gate_custody'), true);
  await rename(ancestor, alternate);
  await rename(saved, ancestor);
  const restored = await hostOwnerGateIdentity(gate, [], 'pilot_gate_custody');
  assert.equal(restored.state, 'closed');
  assert.notEqual(restored.identity, first.identity, 'restoring an ancestor must invalidate the receipt');
  await writeFile(gate, 'closed \n');
  const rewritten = await hostOwnerGateIdentity(gate, [], 'pilot_gate_custody');
  assert.equal(rewritten.state, 'closed');
  assert.notEqual(rewritten.identity, first.identity, 'rewritten bytes change the identity');
  await writeFile(gate, 'open');
  assert.equal((await hostOwnerGateIdentity(gate, [], 'pilot_gate_custody')).state, 'open');
  assert.equal(await hostOwnerGateOpen(gate, [], 'pilot_gate_custody', 'closed'), false);
  await assert.rejects(hostOwnerGateIdentity(gate, [directory], 'pilot_gate_custody'), { message: 'pilot_gate_custody' });
});

void test('#584 the shared renewal check uses the real resolver with the planning gate closed', async () => {
  const direct = (grantId: string, kind: 'brain' | 'tool' | 'agent', resourceId: string, purpose: string, action: string) => {
    const issued = grant(worker, { version: 1, capabilityId: resourceId, purpose, action,
      resource: { scope: gogo, kind, resourceId }, exportAllowed: kind !== 'agent' }, grantId);
    assert.equal(issued.kind, 'direct');
    return issued satisfies Extract<Grant, { kind: 'direct' }>;
  };
  const runWindow = 'run-' + canonicalDigest('pilot');
  const requests: unknown[] = [];
  const statements: string[] = [];
  let historical: Record<string, unknown> = {};
  const sql: Sql = { query(statement, args) {
    statements.push(statement);
    const rows = statement.includes('reasoning_windows')
      ? [{ window_id: args?.[1], starts_at: new Date(start), ends_at: new Date(end), max_calls: 1, openrouter_cap_micros: 425984,
        lane: 'g3', ...historical }]
      : statement.includes('control_grant') ? [{ allowed: true }]
      : statement.includes('tool_manifests') ? [{ digest: hash }] : assert.fail(statement);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const context = authenticate('owner');
  const host: PilotPlanningHost = {
    scope: gogo, environmentId: 'dev', plan: planPath, builderGrants: [direct('builder', 'agent', 'agent', 'execution', 'use')],
    plannerGrants: { 'effect.preplan_read': direct('planner', 'tool', launcherTool('openrouter', runWindow).manifestId, 'reason', 'read'),
      'evidence.read': direct('brief-read', 'brain', 'g5-pilot-planning', 'reason', 'read'),
      'evidence.export': direct('brief-export', 'brain', 'g5-pilot-planning', 'verify', 'export') },
    brief: { runId: 'pilot', content: 'pilot\n', file: 'g5-proof.txt', baseSha: 'b'.repeat(40), repositoryId: 'repo',
      createdAt: start, expiresAt: end, owner },
    briefCurrent: () => Promise.resolve(true), approvalCurrent: () => Promise.resolve(true),
    grant: () => assert.fail('renewal resolved a caller grant'),
    principal: () => ({ broker: { run: (_caller, request, work) => { requests.push(request); return work(sql); } },
      gate: {} as ReturnType<PilotPlanningHost['principal']>['gate'] }),
  };
  let open = true;
  let config: unknown = {};
  let gateClosedReads = 0;
  const { authority } = createPilotPlanning(host, {
    artifactPool: { connect: () => assert.fail('artifact access'), end: () => Promise.resolve() },
    encryption: new ArtifactEncryption(() => assert.fail('decryption')), keyId: 'pilot-key',
    costCenterId: 'pilot', billingAccountId: 'pilot', skillDigest: hash, credentialFile: '/unused',
    forbiddenCredentialRoots: [], enabled: () => Promise.resolve(open),
    planningGate: () => { gateClosedReads++; return Promise.resolve({ closed: !open, identity: closed.identity }); },
    effectiveConfig: () => Promise.resolve(config),
  });
  // The committed decision was pinned from an open-gate planning read.
  const digests = await authority.resolvePlanDigests(context, planPath);
  const committed = { ...planAuthority().plan, path: planPath, effectiveConfigDigest: digests.effectiveConfigDigest,
    budgetPolicyDigest: digests.budgetPolicyDigest, grantSnapshotDigest: digests.grantSnapshotDigest,
    pinnedModels: [
      { provider: 'openrouter', model: 'openai/gpt-6.2-astra', family: 'gpt' },
      { provider: 'claude', model: 'claude-fable-5-2', family: 'claude' },
    ] };
  historical = { historical_digest: committed.budgetPolicyDigest, historical_plan: committed,
    historical_plan_bytes: planBytes(committed), historical_plan_digest: planDigest(committed) };

  open = false;
  assert.deepEqual(await authority.planningGate?.(), closed);
  assert.equal(gateClosedReads, 1);
  statements.length = 0;
  requests.length = 0;
  assert.deepEqual(await renewalPlanBindings(context, committed, authority), { digests: {
    effectiveConfigDigest: committed.effectiveConfigDigest, grantSnapshotDigest: committed.grantSnapshotDigest,
    budgetPolicyDigest: committed.budgetPolicyDigest }, stale: [] });
  // renew keeps its own Owner transaction; the probe's snapshot makes the same resolver read only in that snapshot.
  assert.deepEqual(await renewalPlanBindings(context, committed, authority, { importSnapshot: probeSnapshot }),
    await renewalPlanBindings(context, committed, authority));
  assert.deepEqual(requests, [{ purpose: 'command', action: 'read' },
    { purpose: 'command', action: 'read', readOnly: true, importSnapshot: probeSnapshot }, { purpose: 'command', action: 'read' }]);
  assert.ok(statements.length > 0 && statements.every(statement => !/control_grant|reserve|usage_/u.test(statement)), statements.join('\n'));
  // A candidate whose effective config differs is named, exactly what renew refuses as stale_plan_binding.
  config = { image: 'rebuilt' };
  assert.deepEqual((await renewalPlanBindings(context, committed, authority)).stale, ['effectiveConfigDigest']);
  // Planning itself stays gated, and a missing renewal resolver never falls back to it.
  await assert.rejects(authority.resolvePlanDigests(context, planPath), { message: 'pilot_planning_disabled' });
  await assert.rejects(renewalPlanBindings(context, committed, {}), { message: 'renewal_authority_unavailable' });
  await assert.rejects(renewalPlanBindings(context, committed, undefined), { message: 'renewal_authority_unavailable' });
});
