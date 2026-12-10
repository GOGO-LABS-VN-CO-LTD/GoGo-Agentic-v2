// Issue #429: the on-demand lane applies the same TAP gate as CI. A full-slot run must satisfy the slot's
// trusted-admission observation (minimum, protected names, no skip/todo). A filtered run cannot meet the
// minimum by design, so it must at least have run one matching case and failed none.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { namePattern } from './integration-one-filter.ts';
import { policySchema } from './trusted-admission/contract.ts';
import { observeSuite } from './trusted-admission/gate.ts';
import { requireObservation } from './trusted-admission/verify.ts';

export function filteredRunProblem(tap: string, input: string): string | undefined {
  const lines = tap.split(/\r?\n/u);
  const count = (field: string) => {
    const values = lines.filter(line => line.startsWith(`# ${field} `));
    return values.length === 1 ? Number(values[0]!.slice(field.length + 3)) : NaN;
  };
  if (!(count('pass') >= 1)) return 'no test matched the pattern';
  for (const field of ['fail', 'cancelled', 'todo']) if (count(field) !== 0) return `filtered run has ${field} ${count(field)}`;
  const pattern = namePattern(input);
  const parents: string[] = [];
  for (const [index, line] of lines.entries()) {
    const record = /^((?: {4})*)(# Subtest: |ok \d+ - )(.+)$/.exec(line);
    if (!record) continue;
    const [, indent = '', kind, label = ''] = record;
    const depth = indent.length / 4;
    const name = label.replaceAll('\\#', '#');
    parents.length = depth;
    if (kind === '# Subtest: ') {
      parents.push(name);
    } else if (depth === 0 && lines[index - 2] === '1..0' && lines[index - 1] === `# Subtest: ${label}`) {
      // Node 22 emits an empty plan followed by an ok record for the file itself.
      continue;
    } else if (!/ # (?:SKIP|TODO)\b/i.test(label) &&
        (name.match(pattern) || [...parents, name].join(' ').match(pattern))) {
      return undefined;
    }
  }
  return 'no test matched the pattern';
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [slot, file, pattern = ''] = process.argv.slice(2);
  const policy = policySchema.parse(JSON.parse(readFileSync('tools/trusted-admission/policy.json', 'utf8')));
  const gate = policy.roster.find(entry => entry.slot === slot);
  if (gate?.kind !== 'tap' || !file) { console.error('Usage: integration-one-gate.ts <slot> <tap-log> [pattern]'); process.exit(2); }
  const tap = readFileSync(file, 'utf8');
  if (pattern) {
    const problem = filteredRunProblem(tap, pattern);
    if (problem) { console.error(`::error::${problem}`); process.exit(1); }
    console.log(`${slot}: filtered run passed (advisory; the full slot gate did not run)`);
  } else {
    requireObservation(observeSuite(gate, tap), gate);
    console.log(`${slot}: slot gate passed`);
  }
}
