import { readFileSync } from 'node:fs';

const rootlessPublishPort = '#391 RootlessKit publishes PostgreSQL outside the client port range';
const baselines = new Map([
  ['integration-postgres-a-entry', 'a-entry'],
  ['integration-postgres-a', 'a'],
]);

// TAP completes each parent after its children. Read results backwards to
// recover the entire parent path, keeping duplicate names as separate results.
// `limit` caps the total serialized size of every expanded path (the multiset keys), checked before a path is
// copied, so a small input with a long shared ancestor cannot expand without bound.
function casePaths(tap: string, limit = Infinity): string[][] {
  const path: string[] = [];
  // Serialized size of the path prefix ending at each depth.
  const prefixSize: number[] = [];
  let expanded = 0;
  const cases: string[][] = [];
  for (const line of tap.split(/\r?\n/u).reverse()) {
    const match = /^((?: {4})*)(?:ok|not ok) \d+ - (.+)$/u.exec(line);
    if (!match) continue;
    const [, indent = '', label = ''] = match;
    const depth = indent.length / 4;
    if (depth > path.length) throw new Error('PostgreSQL A TAP result has no parent');
    path.length = depth;
    prefixSize.length = depth;
    const name = label.replace(/ # (?:SKIP|TODO)(?: .*)?$/iu, '').replaceAll('\\#', '#');
    path.push(name);
    prefixSize.push((prefixSize[depth - 1] ?? 1) + Buffer.byteLength(JSON.stringify(name), 'utf8') + 1);
    expanded += prefixSize[depth]!;
    if (expanded > limit) throw new Error(`PostgreSQL A TAP expanded case paths exceed ${limit} bytes`);
    cases.push([...path]);
  }
  return cases;
}

/**
 * #554 F-01: the admission host expands candidate-controlled text (candidate baseline and guest TAP). Real baselines
 * expand to under 100 KB (a.tap 88,926 bytes on 821c0bf), so 4 MiB leaves room to grow and bounds host memory.
 */
export const admissionExpandedPathLimit = 4 * 1024 * 1024;

/** Repository path of the PostgreSQL A baseline for a slot, or undefined when the slot has none. */
export function postgresABaselinePath(slot: string): string | undefined {
  const baseline = baselines.get(slot);
  return baseline === undefined ? undefined : `tools/postgres-a-baseline/${baseline}.tap`;
}

function protectedBaseline(baseline: string): string {
  return readFileSync(new URL(`./postgres-a-baseline/${baseline}.tap`, import.meta.url), 'utf8');
}

// Count each path in `expected` up and each path in `observed` down. A positive count is a missing result,
// a negative count an unexpected one.
function multisetDifference(expected: string[][], observed: string[][]) {
  const counts = new Map<string, number>();
  const count = (paths: string[][], delta: number) => {
    for (const path of paths) {
      const key = JSON.stringify(path);
      counts.set(key, (counts.get(key) ?? 0) + delta);
    }
  };
  count(expected, 1);
  count(observed, -1);
  return {
    missing: [...counts].find(([, count]) => count > 0)?.[0],
    unexpected: [...counts].find(([, count]) => count < 0)?.[0],
  };
}

function requireBaselineCases(slot: string, expected: string[][], tap: string, limit = Infinity) {
  const { missing, unexpected } = multisetDifference(expected, casePaths(tap, limit));
  if (missing || unexpected) {
    throw new Error(`${slot} TAP case multiset differs from Linux baseline. Missing: ${missing ?? 'none'}. Unexpected: ${unexpected ?? 'none'}`);
  }
}

export function requirePostgresACases(slot: string, tap: string, admissionGuest = false) {
  const baseline = baselines.get(slot);
  if (!baseline) return;
  // Linux CI run 49707262561 (PostgreSQL A source unchanged on da53158)
  // supplied the results. Guest-like run 49466492548 supplied Linux guest #391.
  const expected = casePaths(protectedBaseline(baseline));
  requireBaselineCases(slot, expected.filter(path => admissionGuest || path[0] !== rootlessPublishPort), tap);
}

/**
 * #554: the admission guest runs candidate tests, so the expected cases come from the candidate's baseline file,
 * read as data from the candidate commit. That file is a policy path, so any change to it changes the proposed
 * policy digest and needs an Owner approval of that digest. The candidate may only add results: every protected
 * result path keeps at least its protected multiplicity. The guest TAP must then equal the candidate baseline.
 */
export function requireAdmittedPostgresACases(slot: string, tap: string, candidateBaseline: string | undefined) {
  const baseline = baselines.get(slot);
  if (!baseline) return;
  if (candidateBaseline === undefined) throw new Error(`${slot} candidate PostgreSQL A baseline is missing`);
  const expected = casePaths(candidateBaseline, admissionExpandedPathLimit);
  const { missing } = multisetDifference(casePaths(protectedBaseline(baseline), admissionExpandedPathLimit), expected);
  if (missing) throw new Error(`${slot} candidate baseline removes a protected PostgreSQL A result: ${missing}`);
  requireBaselineCases(slot, expected, tap, admissionExpandedPathLimit);
}
