import { readFileSync } from 'node:fs';

const rootlessPublishPort = '#391 RootlessKit publishes PostgreSQL outside the client port range';
const baselines = new Map([
  ['integration-postgres-a-entry', 'a-entry'],
  ['integration-postgres-a', 'a'],
]);

// TAP completes each parent after its children. Read results backwards to
// recover the entire parent path, keeping duplicate names as separate results.
function casePaths(tap: string): string[][] {
  const path: string[] = [];
  const cases: string[][] = [];
  for (const line of tap.split(/\r?\n/u).reverse()) {
    const match = /^((?: {4})*)(?:ok|not ok) \d+ - (.+)$/u.exec(line);
    if (!match) continue;
    const [, indent = '', label = ''] = match;
    const depth = indent.length / 4;
    if (depth > path.length) throw new Error('PostgreSQL A TAP result has no parent');
    path.length = depth;
    path.push(label.replace(/ # (?:SKIP|TODO)(?: .*)?$/iu, '').replaceAll('\\#', '#'));
    cases.push([...path]);
  }
  return cases;
}

export function requirePostgresACases(slot: string, tap: string, admissionGuest = false) {
  const baseline = baselines.get(slot);
  if (!baseline) return;
  // Linux CI run 49707262561 (PostgreSQL A source unchanged on da53158)
  // supplied the results. Guest-like run 49466492548 supplied Linux guest #391.
  const expected = casePaths(readFileSync(new URL(`./postgres-a-baseline/${baseline}.tap`, import.meta.url), 'utf8'));
  const counts = new Map<string, number>();
  const count = (paths: string[][], delta: number) => {
    for (const path of paths) {
      const key = JSON.stringify(path);
      counts.set(key, (counts.get(key) ?? 0) + delta);
    }
  };
  count(expected.filter(path => admissionGuest || path[0] !== rootlessPublishPort), 1);
  count(casePaths(tap), -1);
  const missing = [...counts].find(([, count]) => count > 0)?.[0];
  const unexpected = [...counts].find(([, count]) => count < 0)?.[0];
  if (missing || unexpected) {
    throw new Error(`${slot} TAP case multiset differs from Linux baseline. Missing: ${missing ?? 'none'}. Unexpected: ${unexpected ?? 'none'}`);
  }
}
