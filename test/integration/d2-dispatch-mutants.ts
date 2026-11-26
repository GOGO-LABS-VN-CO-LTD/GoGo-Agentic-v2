import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { sha256 } from '../../src/contracts/digests.ts';

export const dispatchMutants = {
  'dispatch-plain-transaction': {
    module: 'prepared-dispatch',
    assertion: 'gate and advisory revoke remain blocked by PREPARE after backend death',
    actual: false,
    expected: true,
    replacements: [[
      "sql.query(preparedStatement('PREPARE TRANSACTION', gid))",
      "sql.query('SELECT 1 /* d2b2-prepare-mutant */')",
    ]],
  },
  'dispatch-arm-before-ack': {
    module: 'prepared-dispatch',
    assertion: 'PREPARE without ACK arms zero senders',
    actual: 1,
    expected: 0,
    replacements: [
      ['const ack = await untilAborted(', 'const earlyHandoff = await untilAborted(handoff.arm(call), call);\n          const ack = await untilAborted('],
      ['result = await untilAborted(handoff.arm(call), call);', 'result = earlyHandoff;'],
    ],
  },
  'dispatch-missing-sender-fence': {
    module: 'dispatch-recovery',
    assertion: 'live sender keeps the prepared fence',
    actual: 'resolved',
    expected: 'held',
    replacements: [["if (await config.fence.confirmSenderDead(Object.freeze(row)) !== true) return 'held';", '']],
  },
  'dispatch-resolve-on-caller-signal': {
    module: 'prepared-dispatch',
    probe: 'caller-abort',
    assertion: 'caller abort after PREPARE ACK leaves zero prepared transactions',
    actual: 1,
    expected: 0,
    replacements: [['}, checkout.signal);', '}, signal);']],
  },
} as const;

export type DispatchMutantId = keyof typeof dispatchMutants;

export async function loadDispatchMutant(directory: string, id: DispatchMutantId) {
  const spec = dispatchMutants[id];
  const url = new URL('../../src/brain/' + spec.module + '.ts', import.meta.url);
  const fixed = await readFile(url, 'utf8');
  let mutant = fixed;
  for (const [before, after] of spec.replacements) {
    assert.equal(mutant.split(before).length, 2, id + ' must replace exactly one source site');
    mutant = mutant.replace(before, after);
  }
  assert.notEqual(mutant, fixed);
  // Keep dependencies on the candidate's original modules, including error class identity.
  const source = mutant.replace(/from '([^']+)'/g, (_match, specifier: string) =>
    "from '" + (specifier.startsWith('.') ? new URL(specifier, url).href : import.meta.resolve(specifier)) + "'");
  const path = join(directory, id + '.mts');
  await writeFile(path, source, { flag: 'wx' });
  return { url: pathToFileURL(path).href, fixedDigest: sha256(fixed), mutantDigest: sha256(mutant) };
}
