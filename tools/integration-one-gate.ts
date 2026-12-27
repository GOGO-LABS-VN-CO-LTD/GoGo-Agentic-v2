// Issue #429: the on-demand lane runs one whole integration slot and applies the same TAP gate as CI
// (trusted-admission observation: minimum, protected names, no skip/todo), read from the checked-out
// commit itself. Owner 2026-12-10: no name filter, and only commits that already contain this lane.
import { readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { policySchema } from './trusted-admission/contract.ts';
import { observeSuite } from './trusted-admission/gate.ts';
import { requireObservation } from './trusted-admission/verify.ts';

export function slotGateProblem(slot: string, tap: string, policyText: string): string | undefined {
  const policy = policySchema.parse(JSON.parse(policyText));
  const gate = policy.roster.find(entry => entry.slot === slot);
  if (gate?.kind !== 'tap') return `unknown integration slot ${slot}`;
  try {
    requireObservation(observeSuite(gate, tap), gate);
    return undefined;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

// Real path on both sides: Node resolves import.meta.url through symlinks, so a symlinked tools/ still runs the CLI.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [slot = '', file] = process.argv.slice(2);
  if (!file) { console.error('Usage: integration-one-gate.ts <slot> <tap-log>'); process.exit(2); }
  const problem = slotGateProblem(slot, readFileSync(file, 'utf8'), readFileSync('tools/trusted-admission/policy.json', 'utf8'));
  if (problem) { console.error(`::error::${problem}`); process.exit(1); }
  console.log(`${slot}: slot gate passed`);
}
