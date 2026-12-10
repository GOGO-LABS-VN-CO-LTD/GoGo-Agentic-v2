// Issue #429: the on-demand lane applies the same TAP gate as CI. A full-slot run must satisfy the slot's
// trusted-admission observation (minimum, protected names, no skip/todo). A filtered run cannot meet the
// minimum by design, so it must at least have run one matching case and failed none.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { policySchema } from './trusted-admission/contract.ts';
import { observeSuite } from './trusted-admission/gate.ts';
import { requireObservation } from './trusted-admission/verify.ts';

export function filteredRunProblem(tap: string): string | undefined {
  const count = (field: string) => {
    const values = tap.split(/\r?\n/u).filter(line => line.startsWith(`# ${field} `));
    return values.length === 1 ? Number(values[0]!.slice(field.length + 3)) : NaN;
  };
  if (!(count('pass') >= 1)) return 'no test matched the pattern';
  for (const field of ['fail', 'cancelled', 'todo']) if (count(field) !== 0) return `filtered run has ${field} ${count(field)}`;
  return undefined;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [slot, file, pattern = ''] = process.argv.slice(2);
  const policy = policySchema.parse(JSON.parse(readFileSync(new URL('./trusted-admission/policy.json', import.meta.url), 'utf8')));
  const gate = policy.roster.find(entry => entry.slot === slot);
  if (gate?.kind !== 'tap' || !file) { console.error('Usage: integration-one-gate.ts <slot> <tap-log> [pattern]'); process.exit(2); }
  const tap = readFileSync(file, 'utf8');
  if (pattern) {
    const problem = filteredRunProblem(tap);
    if (problem) { console.error(`::error::${problem}`); process.exit(1); }
    console.log(`${slot}: filtered run passed (advisory; the full slot gate did not run)`);
  } else {
    requireObservation(observeSuite(gate, tap), gate);
    console.log(`${slot}: slot gate passed`);
  }
}
