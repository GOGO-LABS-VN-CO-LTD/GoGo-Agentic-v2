import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Collected } from '../../src/context/collection.ts';
import { provenanceManifest } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { verifyTelegramPlanningManifest } from '../../src/planning/telegram-planning-manifest.ts';
import type { TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { claimedOwnerQuestions, claimedSynthesisContext } from '../../src/planning/telegram-synthesis-prompt.ts';
import { prepareClaimedSynthesis } from '../../src/reasoning/claimed-evidence.ts';
import { modelIdentity } from '../../src/reasoning/routes.ts';
import { gogo } from '../contracts/fixtures.ts';
import { planningTestClaims, planningTestKey, planningTestNow, signPlanningManifest } from '../fixtures/telegram-planning-manifest.ts';

// TGP-P1b I2 (#574, tgp1b-intake-design.md §1, §4): the claimed synthesis prompt, its digests and the pre-spend parks,
// over fakes. The stored-turn binding, the definer read and the adapter CAS on real roles are the PG-A cases.
const environmentId = 'tg-production';
const route = { routeId: telegramIntakeRouteId(environmentId, gogo, '1001', '-2001'), scope: gogo, botId: '1001', chatId: '-2001',
  ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const binding = { environmentId, scope: gogo, route, planner: modelIdentity(productionPlannerRoute),
  critic: modelIdentity(productionCriticRoute), now: planningTestNow };
const key = planningTestKey();
const signed = (acceptance: string[]) => planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: key.signerKeyId,
  directInput: true, acceptance });
const claims = signed([]);
const brain = claims.providerGrantPolicy.brainId;

function item(kind: 'input' | 'file' | 'acceptance', index: number, text: string | Uint8Array): Collected {
  const bytes = typeof text === 'string' ? new TextEncoder().encode(text) : text;
  const ref = { evidenceId: `${kind}-${index}`, revision: 1, digest: sha256(bytes) };
  return { ref, bytes, provenance: { observation: { observedAt: '2026-12-25T00:00:00.000Z' }, ref, ownershipRoot: 'root',
    brain: kind === 'input' ? 'telegram-intake' : brain, origin: { kind, locator: `${kind}-${index}`, sourceRevision: '1' },
    collectedAt: '2026-12-25T00:00:00.000Z', freshUntil: '2099-01-01T00:00:00.000Z' } } as unknown as Collected;
}
const exported = [item('input', 0, 'Add a health endpoint.'), item('file', 1, 'export const a = 1;\n'), item('file', 2, 'test("a")\n')];

void test('#574 claimed synthesis prompt: a pure function of the ordered export; both digests bind the exact values', () => {
  const context = claimedSynthesisContext(claims, binding, exported, 1);
  assert.ok(!('park' in context));
  assert.deepEqual(claimedSynthesisContext(structuredClone(claims), binding, exported.map(entry => ({ ...entry })), 1), context);
  assert.equal(context.promptDigest, sha256(Buffer.from(context.prompt, 'utf8')));
  assert.equal(context.manifestDigest, canonicalDigest(provenanceManifest(exported)));
  for (const entry of exported) assert.ok(context.prompt.includes(JSON.stringify(new TextDecoder().decode(entry.bytes))));
  // The signed scope of the bound route's one repository, and no Owner question in the draft shape.
  assert.ok(context.prompt.includes('"repositoryId":"sandbox"') && context.prompt.includes('"allowedPaths":["src","test"]'));
  assert.ok(context.prompt.includes('"ownerQuestions":[]'));
  // Another file body, another order or another signed scope: another prompt and manifest.
  const changed = claimedSynthesisContext(claims, binding, [exported[0]!, exported[1]!, item('file', 2, 'test("b")\n')], 1);
  assert.ok(!('park' in changed) && changed.promptDigest !== context.promptDigest && changed.manifestDigest !== context.manifestDigest);
  const swapped = claimedSynthesisContext(claims, binding, [exported[0]!, exported[2]!, exported[1]!], 1);
  assert.ok(!('park' in swapped) && swapped.manifestDigest !== context.manifestDigest);
});

void test('#574 claimed synthesis prompt: non-empty signed acceptance parks before any spend; the manifest refuses an unmapped catalog', () => {
  // RED (tgp1b-intake-design.md §4): an acceptance ID named in the objective and a file is still not an acceptance
  // register: the direct input and snapshot files never satisfy it.
  const mentioned = [item('input', 0, 'Satisfy AC-1 please.'), item('file', 1, '// AC-1\n')];
  assert.deepEqual(claimedSynthesisContext(signed(['AC-1']), binding, mentioned, 1), { park: 'unresolved_planning_context' });
  // A non-empty catalog mapping against empty requirements is refused at the signed manifest.
  const draft: TelegramPlanningClaims = structuredClone(claims);
  draft.catalog.checks[0]!.acceptance = ['AC-1'];
  assert.throws(() => verifyTelegramPlanningManifest(signPlanningManifest(draft, key.privateKey),
    { ...binding, key: key.publicKey, signerKeyId: key.signerKeyId }));
  assert.deepEqual(claimedSynthesisContext(draft, binding, exported, 1), { park: 'unresolved_planning_context' });
  // Contract requirements park the same way.
  const contracts = structuredClone(claims);
  contracts.requirements.contracts = [{ contractId: 'api', producer: 'sandbox', consumers: ['client'] }];
  assert.deepEqual(claimedSynthesisContext(contracts, binding, exported, 1), { park: 'unresolved_planning_context' });
});

void test('#574 claimed synthesis prompt: evidence order, request revision, size and encoding park before any spend', () => {
  assert.deepEqual(claimedSynthesisContext(claims, binding, [exported[1]!, exported[0]!, exported[2]!], 1), { park: 'claimed_evidence_order' });
  assert.deepEqual(claimedSynthesisContext(claims, binding, exported.slice(1), 1), { park: 'claimed_evidence_order' });
  assert.deepEqual(claimedSynthesisContext(claims, binding, [...exported, item('acceptance', 3, '{}')], 1), { park: 'claimed_evidence_order' });
  assert.deepEqual(claimedSynthesisContext(claims, binding, exported, 2), { park: 'claimed_request_revision_unsupported' });
  assert.deepEqual(claimedSynthesisContext(claims, binding, [exported[0]!, item('file', 1, 'x'.repeat(25 * 1024))], 1),
    { park: 'context_prompt_too_large' });
  assert.deepEqual(claimedSynthesisContext(claims, binding, [exported[0]!, item('file', 1, new Uint8Array([0xff, 0xfe]))], 1),
    { park: 'context_prompt_too_large' });
});

void test('#574 ownerQuestions channel contract: the supported Telegram revision carries none; another revision denies', () => {
  assert.deepEqual(claimedOwnerQuestions(1), []);
  assert.throws(() => claimedOwnerQuestions(2), { message: 'claimed_request_revision_unsupported' });
});

// The pre-spend path over fake ports: a park before the turn is stored writes nothing and starts nothing; a restart
// whose export rebuilt other bytes parks on the stored turn; an equal export returns the stored turn.
void test('#574 claimed synthesis preparation: parks before prepare, and a changed re-export never replaces the stored turn', async () => {
  const { receipt, facts } = await import('./claimed-synthesis-prompt.fixtures.ts');
  const calls: string[] = [];
  const reads: string[] = [];
  const worker = { channel: 'worker' } as never;
  const goal = { scope: gogo, goalId: facts.goalId };
  // The broker only answers the two reads the reader makes: the definer's direct input and the file collector.
  const reader = { use: <T>(_c: unknown, _g: unknown, items: readonly unknown[], stage: string,
    signal: AbortSignal, consume: (rows: readonly Collected[], signal: AbortSignal) => T | Promise<T>) => {
    reads.push(`${stage}:${items.length}`); return Promise.resolve(consume(exported, signal)); } };
  const run = async (claimsIn: TelegramPlanningClaims, prepared: 'prepared' | 'turn_context_changed') => {
    const turns = {
      facts: () => { calls.push('facts'); return Promise.resolve(facts); },
      prepare: (turn: never) => {
        calls.push('prepare');
        return Promise.resolve(prepared === 'prepared' ? { kind: 'prepared', turnId: 't', turnDigest: canonicalDigest(turn), turn } as const
          : { kind: 'parked', code: 'turn_context_changed' } as const);
      },
    };
    return prepareClaimedSynthesis({ broker: {} as never, worker, binding: () => binding, claims: claimsIn, planning: {} as never,
      goal, open: () => Promise.reject(new Error('no key')), turns, receipt, route: productionPlannerRoute,
      signal: new AbortController().signal, reader: () => reader });
  };
  assert.deepEqual(await run(signed(['AC-1']), 'prepared'), { kind: 'parked', code: 'unresolved_planning_context' });
  assert.deepEqual(calls, ['facts']);
  assert.deepEqual(reads, ['export:3']);
  calls.length = 0;
  assert.deepEqual(await run(claims, 'turn_context_changed'), { kind: 'parked', code: 'turn_context_changed' });
  assert.deepEqual(calls, ['facts', 'prepare']);
  const ready = await run(claims, 'prepared');
  assert.equal(ready.kind, 'ready');
  if (ready.kind !== 'ready') return;
  const context = claimedSynthesisContext(claims, binding, exported, 1);
  assert.ok(!('park' in context));
  assert.deepEqual(ready.turn.context, { manifestDigest: context.manifestDigest, promptDigest: context.promptDigest });
  assert.equal(ready.prompt, context.prompt);
});
