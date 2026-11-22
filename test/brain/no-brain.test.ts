import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import { NO_BRAIN } from '../../src/brain/activity.ts';
import { createReasoningActivity } from '../../src/reasoning/activity.ts';

type ReasoningConfig = Parameters<typeof createReasoningActivity>[0];
const root = join(import.meta.dirname, '../..');

void test('S4b refuses to create a reasoning Activity without effect policy ports', async () => {
  await assert.rejects(createReasoningActivity({ brain: NO_BRAIN } as ReasoningConfig), { message: 'effect_policy_required' });
});

// NO_BRAIN is a frozen object compared by identity. Data from config, environment, a request or
// a Temporal payload is a copy, never that object, so it cannot switch the Brain gate off.
void test('data shaped like the NO_BRAIN opt-out cannot switch the Brain gate off', async () => {
  const forged: [string, unknown][] = [
    ['JSON from config, env or a request', JSON.parse('{"kind":"no_brain"}')],
    ['JSON round trip of the constant (a Temporal payload)', JSON.parse(JSON.stringify(NO_BRAIN))],
    ['structured clone', structuredClone(NO_BRAIN)],
    ['spread copy', { ...NO_BRAIN }],
    ['frozen look-alike', Object.freeze({ kind: 'no_brain' as const })],
    ['string', 'no_brain'],
  ];
  for (const [name, brain] of forged) {
    await assert.rejects(createReasoningActivity({ brain } as unknown as ReasoningConfig),
      { message: 'brain_gate_required' }, name);
  }
});

async function sources(directory: string): Promise<string[]> {
  const entries = await readdir(directory, { withFileTypes: true });
  const nested = await Promise.all(entries.map(entry => entry.isDirectory()
    ? sources(join(directory, entry.name)) : Promise.resolve(entry.name.endsWith('.ts') ? [join(directory, entry.name)] : [])));
  return nested.flat();
}

// Application code names NO_BRAIN in two places: its definition and the reasoning Activity's
// identity check. A production composition root that chose this constant would have to edit this
// list. The guard covers the named constant only: a root passing its own function, for example
// `async () => ({ kind: 'none' })`, also opts out and only review catches that.
const NO_BRAIN_SOURCES = ['src/brain/activity.ts', 'src/reasoning/activity.ts'];
void test('no application module can choose the NO_BRAIN opt-out', async () => {
  const naming: string[] = [];
  for (const file of await sources(join(root, 'src'))) {
    if (/\bNO_BRAIN\b|['"]no_brain['"]/.test(await readFile(file, 'utf8'))) naming.push(relative(root, file));
  }
  assert.deepEqual(naming.sort(), NO_BRAIN_SOURCES);
});
