import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { openRouterEndpoint, openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { CLI_ROUTES, modelIdentity, ROUTES } from '../../src/reasoning/routes.ts';
import { openPlannerProvider, productionCriticRoute, productionPlannerRoute, ProductionPlanningProvidersSchema,
  requireProductionPlanningProviders, verifiedPlannerTurn } from '../../src/entry/production-planning.ts';
import { runTelegramProductionCli } from '../../src/entry/telegram-production.ts';
import { installTelegramReasoning } from '../../src/entry/telegram-reasoning-installation.ts';
import { installTelegramProduction } from '../../src/entry/telegram-production-installation.ts';
import { attesterOtherCa, attesterTestPin, caFingerprintOf } from '../fixtures/attester-pin.ts';
import { gogo } from './fixtures.ts';

const run = promisify(execFile);
const root = fileURLToPath(new URL('../..', import.meta.url));
const entry = join(root, 'src/entry/telegram-production.ts');
const preload = join(root, 'src/entry/telegram-production-preload.ts');
const reasoningEntry = join(root, 'src/entry/reasoning-worker.ts');
const reasoningPreload = join(root, 'src/entry/telegram-reasoning-preload.ts');

const plannerRoute = productionPlannerRoute;
const providers = (overrides: Record<string, unknown> = {}) => ({
  planner: { keyFile: '/custody/planner/key', capMicros: 300_000 }, privacyReviewId: 'privacy-review-1', ...overrides,
});

// The provider transport boundary: a local HTTP server stands in for the provider during qualification only.
// The adapters keep their constant endpoint; the fetcher records it and forwards the request to this server.
async function providerServer(t: TestContext, reply: (body: Record<string, unknown>) => { status?: number; body: unknown }) {
  const seen: { url: string; headers: Record<string, string>; body: Record<string, unknown> }[] = [];
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
      seen[seen.length - 1]!.body = body;
      const answer = reply(body);
      response.writeHead(answer.status ?? 200, { 'content-type': 'application/json' });
      response.end(JSON.stringify(answer.body));
    });
  });
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done));
  t.after(() => new Promise<void>(done => server.close(() => done())));
  const base = 'http://127.0.0.1:' + (server.address() as AddressInfo).port;
  const fetcher: typeof fetch = (input, init) => {
    const url = input instanceof Request ? input.url : input instanceof URL ? input.href : input;
    const headers = Object.fromEntries(new Headers(init?.headers).entries());
    seen.push({ url, headers, body: {} });
    return fetch(base + new URL(url).pathname, init);
  };
  return { fetcher, seen };
}

const completion = (overrides: Record<string, unknown> = {}) => ({
  id: 'gen-planner-1', model: plannerRoute.model, choices: [{ message: { content: JSON.stringify({ candidate: {} }) } }],
  usage: { prompt_tokens: 2_000, completion_tokens: 500, cost: 0.05 }, ...overrides,
});

void test('#574 TGP-P1b planner accepts only the pinned GPT route with reported usage and cost under its cap', async t => {
  let current: Record<string, unknown> = {};
  const { fetcher, seen } = await providerServer(t, () => ({ body: completion(current) }));
  const planner = verifiedPlannerTurn(openRouterTurn('planner-key', fetcher), plannerRoute, 300_000);
  const accepted = await planner('Plan this objective', AbortSignal.timeout(5_000));
  assert.ok(accepted.ok);
  assert.equal(accepted.billedMicros, 50_000);
  assert.deepEqual(accepted.proposal, { candidate: {} });
  assert.equal(seen[0]?.url, openRouterEndpoint);
  assert.equal(seen[0]?.body.model, plannerRoute.model);
  const cases: [Record<string, unknown>, string][] = [
    [{ model: 'anthropic/claude-opus-5-5' }, 'planner_model_mismatch'],
    [{ model: 'openai/gpt-6.2-sol' }, 'planner_model_mismatch'],
    [{ usage: { prompt_tokens: 2_000, completion_tokens: 500 } }, 'planner_usage_missing'],
    [{ usage: { cost: 0.05 } }, 'planner_usage_missing'],
    // Under the route's reserve but over this purpose's cap.
    [{ usage: { prompt_tokens: 2_000, completion_tokens: 500, cost: 0.35 } }, 'planner_over_cap'],
    [{ choices: [{ message: { content: 'not json' } }] }, 'planner_failed'],
  ];
  for (const [overrides, code] of cases) {
    current = overrides;
    const result = await planner('Plan this objective', AbortSignal.timeout(5_000));
    assert.ok(!result.ok, code);
    assert.equal(result.code, code);
  }
});

void test('#574 TGP-P1b planner is the OpenRouter synthesis default, critic the pinned Claude CLI; review required', () => {
  // Code defaults (Owner 2026-12-25): the lightest task on OpenRouter, critique on the subscription CLI slot.
  assert.deepEqual(modelIdentity(productionPlannerRoute), modelIdentity(ROUTES.synthesis));
  assert.equal(productionPlannerRoute.provider, 'openrouter');
  assert.deepEqual(modelIdentity(productionCriticRoute), modelIdentity(CLI_ROUTES.challenger));
  assert.equal(productionCriticRoute.ledger, 'claude_cli');
  assert.notEqual(productionPlannerRoute.family, productionCriticRoute.family);
  assert.equal(requireProductionPlanningProviders(providers()).privacyReviewId, 'privacy-review-1');
  assert.throws(() => requireProductionPlanningProviders(undefined), { message: 'telegram_production_planning_providers' });
  assert.throws(() => requireProductionPlanningProviders(providers({ privacyReviewId: undefined })),
    { message: 'telegram_production_provider_review_required' });
  // The model is not configurable yet, and the critic holds no provider key: both are refused, not ignored.
  assert.equal(ProductionPlanningProvidersSchema.safeParse(providers({ planner: { route: { provider: 'claude', model: 'claude-opus-5-5',
    family: 'claude' }, keyFile: '/custody/planner/key', capMicros: 1 } })).success, false);
  assert.equal(ProductionPlanningProvidersSchema.safeParse(providers({ critic: { keyFile: '/custody/critic/key', capMicros: 1 } })).success,
    false);
  assert.equal(ProductionPlanningProvidersSchema.safeParse(providers({ planner: { keyFile: 'relative/key', capMicros: 1 } })).success,
    false);
});

void test('#574 TGP-P1b a purpose service reads only its own key, from custody, and only after the review', async t => {
  const custody = await realpath(await mkdtemp(join(tmpdir(), 'tg-planning-keys-')));
  t.after(() => rm(custody, { recursive: true, force: true }));
  const planner = join(custody, 'planner');
  await mkdir(planner, { mode: 0o700 });
  await writeFile(join(planner, 'key'), 'planner-key\n', { mode: 0o600 });
  const input = providers({ planner: { keyFile: join(planner, 'key'), capMicros: 300_000 } });
  const { fetcher, seen } = await providerServer(t, () => ({ body: completion() }));
  const port = await openPlannerProvider(input, ['/fixture/forbidden'], fetcher);
  assert.ok((await port('Plan', AbortSignal.timeout(5_000))).ok);
  assert.equal(seen[0]?.headers.authorization, 'Bearer planner-key');
  // A key readable by others is refused, and so is a key under a forbidden root.
  await chmod(join(planner, 'key'), 0o644);
  await assert.rejects(openPlannerProvider(input, [], fetcher), { message: 'telegram_production_provider_custody' });
  await chmod(join(planner, 'key'), 0o600);
  await assert.rejects(openPlannerProvider(input, [custody], fetcher), { message: 'telegram_production_provider_custody' });
  // No review recorded: refused before any key is opened.
  await assert.rejects(openPlannerProvider({ ...input, privacyReviewId: undefined }, [], fetcher),
    { message: 'telegram_production_provider_review_required' });
  assert.equal(seen.length, 1);
});

async function entryRun(args: string[]) {
  const env = { PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? '' };
  try {
    const { stdout } = await run(process.execPath, args, { cwd: root, env, timeout: 60_000 });
    return { code: 0, lines: stdout.trim().split('\n') };
  } catch (error) {
    const failed = error as { code?: number; stdout?: string };
    return { code: failed.code ?? -1, lines: (failed.stdout ?? '').trim().split('\n') };
  }
}

const parsed = (lines: string[]) => lines.map(line => JSON.parse(line) as unknown);

void test('#574 TGP-P1b the release entry runs its preload and stops at the installation module, not at missing config', async () => {
  // Without the preload the release entry has no deployment.
  assert.deepEqual(parsed((await entryRun(['--import', 'tsx', entry, 'doctor'])).lines),
    [{ status: 'blocked', code: 'telegram_production_config_required' }]);
  // With it, the preload loads the release's managed loader (I6d F-04); with no commissioned config installed beside
  // it, the loader refuses in the preload and the entry never runs.
  const preloaded = await entryRun(['--import', 'tsx', '--import', preload, entry, 'doctor']);
  assert.equal(preloaded.code, 1);
  assert.deepEqual(parsed(preloaded.lines), [{ status: 'blocked', code: 'telegram_production_config_required' }]);
});

// I6d slice 5: the profile's reasoning process is the standalone reasoning entry under its own release preload. Without
// it the entry has no deployment; with it, the preload loads the same managed loader as the Telegram entry, and with no
// commissioned config installed it refuses in the preload: the reasoning entry never evaluates.
void test('#574 I6d the reasoning release pairs its preload with the standalone reasoning entry', async () => {
  const bare = await entryRun(['--import', 'tsx', reasoningEntry]);
  assert.notEqual(bare.code, 0);
  const preloaded = await entryRun(['--import', 'tsx', '--import', reasoningPreload, reasoningEntry]);
  assert.equal(preloaded.code, 1);
  assert.deepEqual(parsed(preloaded.lines), [{ status: 'blocked', code: 'telegram_production_config_required' }]);
});

void test('#574 TGP-P1b an installed deployment configures the entry once; a failing or partial module configures nothing', async () => {
  await assert.rejects(installTelegramProduction(() => { throw new Error('secret detail'); }),
    { message: 'telegram_production_installation_unavailable' });
  await assert.rejects(installTelegramProduction(() => ({ config: {} }) as never), { message: 'telegram_production_installation_unavailable' });
  const lines: string[] = [];
  assert.equal(await runTelegramProductionCli(['doctor'], line => lines.push(line)), 1);
  const config = { profile: 'telegram-production', environmentId: 'tg-production' };
  const control = { intakeKeyId: 'telegram-intake-key', intakeReaders: [{ scope: gogo, principalId: 'planner', actorId: 'planner',
    purpose: 'planning', export: true }], close: () => Promise.resolve() };
  // I6d slice 1: the complete claimed bundle (test doubles for the ports; values are later slices).
  const fn = () => Promise.resolve(undefined);
  const claimedSteps = { observation: { keyId: 'claimed-observation-v1', encryption: { seal: fn, open: fn } }, receipts: { verify: fn },
    plannerDispatch: fn, criticDispatch: fn, attester: attesterTestPin };
  const reasoning = { claimedPlanning: { binding: () => undefined, open: fn }, claimedSteps };
  const deployment = { config, https: () => Promise.reject(new Error('no Bot API')), control };
  // An absent or partial claimed bundle configures nothing: ingress starts every Goal on the claimed path. I6d 5b-1: the
  // bundle is the reasoning process's, required by its installation before anything else is read.
  for (const partial of [{}, { claimedSteps }, { claimedPlanning: reasoning.claimedPlanning },
    { ...reasoning, claimedPlanning: { binding: () => undefined } }, { ...reasoning, claimedSteps: { ...claimedSteps, criticDispatch: undefined } },
    { ...reasoning, claimedSteps: { ...claimedSteps, attester: { ...attesterTestPin, key: undefined } } },
    // F-01: no CA, no fingerprint, or a fingerprint of another CA.
    { ...reasoning, claimedSteps: { ...claimedSteps, attester: { ...attesterTestPin, ca: undefined } } },
    { ...reasoning, claimedSteps: { ...claimedSteps, attester: { ...attesterTestPin, caFingerprint: undefined } } },
    { ...reasoning, claimedSteps: { ...claimedSteps, attester: { ...attesterTestPin, caFingerprint: caFingerprintOf(attesterOtherCa) } } },
    { ...reasoning, claimedSteps: { ...claimedSteps, observation: { keyId: '', encryption: { seal: fn, open: fn } } } }]) {
    await assert.rejects(installTelegramReasoning(() => ({ config, reasoning: partial }) as never, {}),
      { message: 'telegram_production_claimed_bundle' }, JSON.stringify(Object.keys(partial)));
  }
  // The intake key and the commissioned readers are part of the installed deployment: absent, empty or duplicated,
  // nothing is configured.
  for (const partial of [{}, { ...control, intakeKeyId: undefined }, { ...control, intakeReaders: [] },
    { ...control, intakeReaders: [...control.intakeReaders, { ...control.intakeReaders[0]!, actorId: 'other' }] },
    // I6d 5c-2: no release of the control ports.
    { ...control, close: undefined }]) {
    await assert.rejects(installTelegramProduction(() => ({ ...deployment, control: partial }) as never),
      { message: 'telegram_production_installation_unavailable' });
  }
  await installTelegramProduction(() => deployment as never);
  await assert.rejects(installTelegramProduction(() => deployment as never), { message: 'telegram_production_already_configured' });
  // The entry now reads the installed deployment and stops at that deployment's own config check.
  assert.equal(await runTelegramProductionCli(['doctor'], line => lines.push(line)), 1);
  assert.deepEqual(parsed(lines), [{ status: 'blocked', code: 'telegram_production_config_required' },
    { status: 'blocked', code: 'telegram_production_config' }]);
});
