import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import { installTelegramPlanningManifest, readTelegramPlanningManifest } from '../../src/persistence/telegram-planning-manifest.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { launcherTool, modelIdentity } from '../../src/reasoning/routes.ts';
import { telegramPlanningManifestBytes, verifyTelegramPlanningManifest } from '../../src/planning/telegram-planning-manifest.ts';
import type { SignedTelegramPlanningManifest, TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { planningLauncherRows, planningTestClaims, planningTestDirectInput, planningTestKey, planningTestNow, signPlanningManifest } from '../fixtures/telegram-planning-manifest.ts';
import { gogo, workspace } from './fixtures.ts';

const environmentId = 'tg-production';
const route = { routeId: telegramIntakeRouteId(environmentId, gogo, '1001', '-2001'), scope: gogo, botId: '1001', chatId: '-2001',
  ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const key = planningTestKey();
const binding = { environmentId, scope: gogo, route, planner: modelIdentity(productionPlannerRoute),
  critic: modelIdentity(productionCriticRoute), now: planningTestNow };
const claims = planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: key.signerKeyId });
const signed = signPlanningManifest(claims, key.privateKey);
const verifying = { ...binding, key: key.publicKey, signerKeyId: key.signerKeyId };

function edit(change: (draft: TelegramPlanningClaims) => void, signer = key.privateKey) {
  const draft = structuredClone(claims);
  change(draft);
  return signPlanningManifest(draft, signer);
}

void test('#574 TGP-P1b the planning manifest verifies only with the pinned Owner signer over its canonical bytes', () => {
  const verified = verifyTelegramPlanningManifest(signed, verifying);
  assert.equal(verified.digest, sha256(telegramPlanningManifestBytes(claims)));
  assert.deepEqual(verified.claims, claims);
  const other = planningTestKey();
  // Another key, a manifest naming another signer, or bytes changed after signing.
  assert.throws(() => verifyTelegramPlanningManifest(signPlanningManifest(claims, other.privateKey), verifying),
    { message: 'planning_manifest_signature' });
  assert.throws(() => verifyTelegramPlanningManifest(edit(draft => { draft.signerKeyId = other.signerKeyId; }), verifying),
    { message: 'planning_manifest_signature' });
  assert.throws(() => verifyTelegramPlanningManifest({ ...signed, claims: { ...claims, rollback: 'Other.' } }, verifying),
    { message: 'planning_manifest_signature' });
  assert.throws(() => verifyTelegramPlanningManifest({ ...signed, extra: true }, verifying), { message: 'planning_manifest_invalid' });
});

void test('#574 TGP-P1b the planning manifest binds its environment, Product, route facts, window and release models', () => {
  for (const [change, code] of [
    [(draft: TelegramPlanningClaims) => { draft.environmentId = 'tg-staging'; }, 'planning_manifest_binding'],
    [(draft: TelegramPlanningClaims) => { draft.scope = { ...workspace, productId: 'other' }; }, 'planning_manifest_binding'],
    [(draft: TelegramPlanningClaims) => { draft.routeId = 'other-route'; }, 'planning_manifest_binding'],
    [(draft: TelegramPlanningClaims) => { draft.routeDigest = 'b'.repeat(64); }, 'planning_manifest_binding'],
    [(draft: TelegramPlanningClaims) => { draft.notAfter = '2026-12-24T00:00:00.000Z'; }, 'planning_manifest_expired'],
    [(draft: TelegramPlanningClaims) => { draft.notBefore = '2026-12-26T00:00:00.000Z'; }, 'planning_manifest_expired'],
    [(draft: TelegramPlanningClaims) => { draft.models.critic = { ...draft.models.critic, model: 'claude-opus-5-5' }; }, 'planning_manifest_models'],
    [(draft: TelegramPlanningClaims) => { draft.models.planner = { ...draft.models.planner, model: 'openai/gpt-6.2-sol' }; }, 'planning_manifest_models'],
  ] as const) {
    assert.throws(() => verifyTelegramPlanningManifest(edit(change), verifying), { message: code });
  }
  // A route whose facts changed after commissioning is another route for this manifest.
  assert.throws(() => verifyTelegramPlanningManifest(signed, { ...verifying, route: { ...route, allowedPaths: ['src'] } }),
    { message: 'planning_manifest_binding' });
});

void test('#574 TGP-P1b the planning manifest catalog resolves and the route stays inside one commissioned repository', () => {
  for (const change of [
    (draft: TelegramPlanningClaims) => { draft.repositories[0]!.commandIds = ['missing']; },
    (draft: TelegramPlanningClaims) => { draft.repositories[0]!.checkIds = ['missing']; },
    (draft: TelegramPlanningClaims) => { draft.catalog.checks[0]!.acceptance = ['AC-2']; },
    (draft: TelegramPlanningClaims) => { draft.catalog.checks[0]!.dod.verificationCheckId = 'other'; },
    (draft: TelegramPlanningClaims) => { draft.catalog.commands.push({ commandId: 'unit', argv: ['true'] }); },
  ]) assert.throws(() => verifyTelegramPlanningManifest(edit(change), verifying), { message: 'planning_manifest_catalog' });
  for (const change of [
    (draft: TelegramPlanningClaims) => { draft.repositories[0]!.allowedPaths = ['src']; },
    (draft: TelegramPlanningClaims) => { draft.repositories[0]!.baseRef = 'develop'; },
    (draft: TelegramPlanningClaims) => { draft.repositories[0]!.repository = 'GOGO-LABS-VN-CO-LTD/other'; },
  ]) assert.throws(() => verifyTelegramPlanningManifest(edit(change), verifying), { message: 'planning_manifest_route_scope' });
  // tgp1b-storage.md §2.1: snapshot files are unique, exact files inside both the repository ceilings and the route.
  for (const change of [
    (draft: TelegramPlanningClaims) => { draft.repositories[0]!.snapshotPaths = ['src/index.ts', 'src/index.ts']; },
    (draft: TelegramPlanningClaims) => { draft.repositories[0]!.snapshotPaths = ['docs/readme.md']; },
    (draft: TelegramPlanningClaims) => { draft.repositories[0]!.allowedPaths = ['src', 'test', 'docs'];
      draft.repositories[0]!.snapshotPaths = ['docs/readme.md']; },
  ]) assert.throws(() => verifyTelegramPlanningManifest(edit(change), verifying), { message: 'planning_manifest_snapshot_paths' });
  for (const snapshotPaths of [[], ['src/'], ['src/../x']]) {
    assert.throws(() => verifyTelegramPlanningManifest(edit(draft => { draft.repositories[0]!.snapshotPaths = snapshotPaths; }), verifying),
      { message: 'planning_manifest_invalid' });
  }
  assert.throws(() => verifyTelegramPlanningManifest(edit(draft => {
    delete (draft.repositories[0] as Partial<TelegramPlanningClaims['repositories'][number]>).snapshotPaths; }), verifying),
  { message: 'planning_manifest_invalid' });
  // A ceiling with a `.` or `..` segment never parses.
  for (const ceiling of ['src/../secrets', '.', 'src//x']) {
    assert.throws(() => verifyTelegramPlanningManifest(edit(draft => { draft.repositories[0]!.allowedPaths = [ceiling]; }), verifying),
      { message: 'planning_manifest_invalid' });
  }
});

void test('#574 TGP-P1b 2a the planning manifest carries the provider grant policy with both slots\' window-bound launchers', () => {
  // A publish-only manifest (pre-2a) never parses: the claim has no provider policy to mint from.
  const publishOnly = structuredClone(claims) as Partial<TelegramPlanningClaims>;
  delete publishOnly.providerGrantPolicy;
  assert.throws(() => verifyTelegramPlanningManifest(signPlanningManifest(publishOnly as TelegramPlanningClaims, key.privateKey), verifying),
    { message: 'planning_manifest_invalid' });
  // TTL above the release ceiling, or an extra field, never parses.
  for (const change of [(draft: TelegramPlanningClaims) => { draft.providerGrantPolicy.ttlSeconds = 3601; },
    (draft: TelegramPlanningClaims) => { Object.assign(draft.providerGrantPolicy, { exportAll: true }); }]) {
    assert.throws(() => verifyTelegramPlanningManifest(edit(change), verifying), { message: 'planning_manifest_invalid' });
  }
  // Launchers swapped between slots, another window's version, another manifest ID: refused.
  for (const change of [
    (draft: TelegramPlanningClaims) => { const { synthesis, challenger } = draft.providerGrantPolicy.launchers;
      draft.providerGrantPolicy.launchers = { synthesis: challenger, challenger: synthesis }; },
    (draft: TelegramPlanningClaims) => { draft.providerGrantPolicy.launchers.synthesis.manifestVersion = launcherTool('openrouter', 'window-2').manifestVersion; },
    (draft: TelegramPlanningClaims) => { draft.providerGrantPolicy.launchers.challenger.manifestId = 'reasoning-launcher-codex'; },
    (draft: TelegramPlanningClaims) => { draft.budget.windowId = 'window-2'; },
  ]) assert.throws(() => verifyTelegramPlanningManifest(edit(change), verifying), { message: 'planning_manifest_launchers' });
  assert.equal(verifyTelegramPlanningManifest(signed, verifying).claims.providerGrantPolicy.launchers.synthesis.destination, 'openrouter');
});

type Row = { revision: number; manifest_digest: string; signer_digest: string; body: unknown };

function readSql(rows: Row[]): Sql {
  const sql = { query: (statement: string) => {
    assert.match(statement, /v2\.telegram_planning_manifest\(\$1\)/u);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  return sql;
}

void test('#574 TGP-P1b the pinned planning manifest reads back only with its own bytes, window and binding', async () => {
  const digest = sha256(telegramPlanningManifestBytes(claims));
  const row = { revision: 1, manifest_digest: digest, signer_digest: key.signerKeyId, body: signed };
  assert.equal((await readTelegramPlanningManifest(readSql([row]), binding)).digest, digest);
  await assert.rejects(readTelegramPlanningManifest(readSql([]), binding), { message: 'planning_manifest_unpinned' });
  const tampered = { ...signed, claims: { ...claims, rollback: 'Other.' } };
  await assert.rejects(readTelegramPlanningManifest(readSql([{ ...row, body: tampered }]), binding), { message: 'planning_manifest_unpinned' });
  await assert.rejects(readTelegramPlanningManifest(readSql([{ ...row, revision: 2 }]), binding), { message: 'planning_manifest_unpinned' });
  await assert.rejects(readTelegramPlanningManifest(readSql([row]), { ...binding, now: new Date('2100-01-01T00:00:00.000Z') }),
    { message: 'planning_manifest_expired' });
});

// A recording v2_provision connection: the Owner pin, the installed revisions and the forward-only trigger.
function installPool(installed: Map<number, string>, pin = key.publicKey, subjects = { owner: true, worker: true },
  launcher?: Parameters<typeof planningLauncherRows>[2], bound = true) {
  const log: string[] = [];
  const pool = { end: () => Promise.resolve(), connect: () => Promise.resolve({
    release() {},
    query(statement: string, args: unknown[] = []) {
      log.push(statement.trim().split(/\s+/u).slice(0, 3).join(' '));
      if (statement.includes('FROM v2.g5_owner_key_pin')) {
        return Promise.resolve({ rows: [{ spki: pin.export({ format: 'der', type: 'spki' }),
          spki_digest: sha256(pin.export({ format: 'der', type: 'spki' })) }], rowCount: 1 });
      }
      if (statement.includes('FROM v2.tool_manifests t JOIN v2.tool_enablement e')) {
        const rows = planningLauncherRows(gogo, args, launcher);
        return Promise.resolve({ rows, rowCount: rows.length });
      }
      if (statement.includes('FROM v2.identity_bindings i')) {
        // The worker's full planning profile (tgp1b-producer.md §0).
        assert.deepEqual([args[6], args[7]], [['command', 'dispatch', 'read', 'export'], ['command', 'planning', 'reason', 'verify']]);
        return Promise.resolve({ rows: [{ owner: subjects.owner, worker: subjects.worker }], rowCount: 1 });
      }
      if (statement.includes('v2.bind_telegram_planning_window')) {
        // tgp1b-budget.md §2: the route window is bound by the stored signed revision, never by argument values.
        assert.deepEqual(args, [claims.routeId, args[1]]);
        return Promise.resolve({ rows: [{ bound }], rowCount: 1 });
      }
      if (statement.includes('SELECT manifest_digest')) {
        const saved = installed.get(args[2] as number);
        return Promise.resolve({ rows: saved ? [{ manifest_digest: saved }] : [], rowCount: saved ? 1 : 0 });
      }
      if (statement.includes('INSERT INTO v2.telegram_planning_manifests')) {
        if ([...installed.keys()].some(revision => revision >= (args[3] as number))) {
          return Promise.reject(Object.assign(new Error('planning_manifest_rollback'), { code: '23514' }));
        }
        installed.set(args[3] as number, args[4] as string);
      }
      return Promise.resolve({ rows: [], rowCount: 0 });
    },
  }) } as unknown as ConnectionPool;
  return { pool, log };
}

void test('#574 TGP-P1b the installer verifies against the pinned Owner key, appends forward and refuses a rollback', async () => {
  const installed = new Map<number, string>();
  const { pool, log } = installPool(installed);
  const first = await installTelegramPlanningManifest(pool, signed, binding);
  assert.deepEqual([...installed], [[1, first.digest]]);
  assert.ok(log.includes('SET LOCAL ROLE'));
  // The same signed manifest again converges; another manifest at the same revision does not.
  await installTelegramPlanningManifest(pool, signed, binding);
  assert.equal(installed.size, 1);
  await assert.rejects(installTelegramPlanningManifest(pool, edit(draft => { draft.rollback = 'Other.'; }), binding),
    { message: 'planning_manifest_conflict' });
  const second = edit(draft => { draft.revision = 3; });
  await installTelegramPlanningManifest(pool, second, binding);
  await assert.rejects(installTelegramPlanningManifest(pool, edit(draft => { draft.revision = 2; }), binding),
    { message: 'planning_manifest_rollback' });
  // A manifest signed by any key other than the deployment's pinned Owner key installs nothing.
  const other = planningTestKey();
  const foreign: SignedTelegramPlanningManifest = signPlanningManifest({ ...claims, revision: 9, signerKeyId: other.signerKeyId }, other.privateKey);
  await assert.rejects(installTelegramPlanningManifest(pool, foreign, binding), { message: 'planning_manifest_signature' });
  assert.deepEqual([...installed.keys()], [1, 3]);
  assert.ok(log.includes('SELECT v2.bind_telegram_planning_window($1,$2) AS'));
  // A window the route cannot own (a pilot or per-Goal binding, another route's, foreign bookings) installs nothing.
  await assert.rejects(installTelegramPlanningManifest(installPool(new Map(), key.publicKey, undefined, undefined, false).pool, signed, binding),
    { message: 'planning_manifest_budget' });
  // The signed grantor must be the route's bound Owner and the worker a service member for command and planning.
  // tgp1b-producer.md §2a: a disabled launcher installs nothing.
  {
    const fresh = new Map<number, string>();
    await assert.rejects(installTelegramPlanningManifest(installPool(fresh, key.publicKey, undefined, row => ({ ...row, enabled: false })).pool,
      signed, binding), { message: 'planning_manifest_launchers' });
    assert.equal(fresh.size, 0);
  }
  for (const subjects of [{ owner: false, worker: true }, { owner: true, worker: false }]) {
    const fresh = new Map<number, string>();
    await assert.rejects(installTelegramPlanningManifest(installPool(fresh, key.publicKey, subjects).pool, signed, binding),
      { message: 'planning_manifest_subjects' });
    assert.equal(fresh.size, 0);
  }
  // No publish-grant policy, a TTL above the release ceiling, or a delegable grant never parses.
  for (const change of [
    (draft: Record<string, unknown>) => { delete draft.publishGrantPolicy; },
    (draft: Record<string, unknown>) => { (draft.publishGrantPolicy as { maxTtlSeconds: number }).maxTtlSeconds = 3601; },
    (draft: Record<string, unknown>) => { (draft.publishGrantPolicy as { delegationAllowed: boolean }).delegationAllowed = true; },
  ]) {
    const draft = structuredClone(claims) as unknown as Record<string, unknown>;
    change(draft);
    assert.throws(() => verifyTelegramPlanningManifest({ claims: draft, signature: signed.signature }, verifying),
      { message: 'planning_manifest_invalid' });
  }
});

void test('#574 TGP-P1b the direct-input authorization is optional, versioned and bound to the pinned destinations', () => {
  // Absent: the manifest still verifies, byte-identical to before; every claimed turn parks on the missing authorization.
  assert.equal(verifyTelegramPlanningManifest(signed, verifying).claims.directInputUse, undefined);
  const authorized = planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: key.signerKeyId, directInput: true });
  assert.deepEqual(verifyTelegramPlanningManifest(signPlanningManifest(authorized, key.privateKey), verifying).claims.directInputUse,
    planningTestDirectInput);
  const change = (mutate: (direct: Record<string, unknown>) => void) => {
    const draft = structuredClone(authorized) as unknown as { directInputUse: Record<string, unknown> };
    mutate(draft.directInputUse);
    return signPlanningManifest(draft as unknown as TelegramPlanningClaims, key.privateKey);
  };
  for (const mutate of [
    (direct: Record<string, unknown>) => { direct.destinations = { synthesis: 'claude', challenger: 'claude' }; },
    (direct: Record<string, unknown>) => { direct.destinations = { synthesis: 'openrouter', challenger: 'openrouter' }; },
    (direct: Record<string, unknown>) => { direct.uses = ['synthesis', 'synthesis']; },
  ]) assert.throws(() => verifyTelegramPlanningManifest(change(mutate), verifying), { message: 'planning_manifest_direct_input' });
  for (const mutate of [
    (direct: Record<string, unknown>) => { direct.version = 2; },
    (direct: Record<string, unknown>) => { direct.requestRevision = 2; },
    (direct: Record<string, unknown>) => { direct.uses = []; },
    (direct: Record<string, unknown>) => { direct.uses = ['publish']; },
    (direct: Record<string, unknown>) => { direct.subject = 'owner'; },
    (direct: Record<string, unknown>) => { delete direct.authorizationId; },
  ]) assert.throws(() => verifyTelegramPlanningManifest(change(mutate), verifying), { message: 'planning_manifest_invalid' });
});
