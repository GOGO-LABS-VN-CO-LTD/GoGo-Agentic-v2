// #578: measure the per-file case inventory of every V2 unit slot from one real run of its protected command, reconcile
// it with the policy gate and write tools/trusted-admission/case-inventory.json. Raise-only data: a file whose blob or
// command later changes earns no retirement credit until the inventory is measured again.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { policySchema, unitExpectation } from './contract.ts';
import { commandShape, inventoryPath, inventorySchema, type CaseInventory } from './retirement.ts';

const record = z.strictObject({ outcome: z.enum(['pass', 'fail']), name: z.string(), nesting: z.number().int().nonnegative(),
  file: z.string(), suite: z.boolean(), skip: z.boolean(), todo: z.boolean() });

export function blobOid(bytes: Buffer): string {
  return createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
}

/**
 * Count one slot file's reporter records like the unit TAP parser: every non-suite pass that is not SKIP or TODO.
 * Each file runs alone, so a case registered through an imported module is credited to the file that runs it.
 */
export function fileRecords(root: string, file: string, lines: readonly string[]) {
  const entry = { blob: blobOid(readFileSync(join(root, file))), counted: [] as string[], skipped: 0, todo: 0 };
  for (const line of lines) {
    if (!line) continue;
    const event = record.parse(JSON.parse(line));
    if (event.outcome === 'fail') throw new Error(`Inventory run failed: ${file}: ${event.name}`);
    if (event.suite) continue;
    if (event.todo) entry.todo++;
    else if (event.skip) entry.skipped++;
    else entry.counted.push(event.name);
  }
  return entry;
}

/** Run the slot command once per listed file, with the command's own env prefix, runner and flags. */
function measure(root: string, script: string, files: readonly string[]): Map<string, string[]> {
  const tokens = script.split(' ');
  const runner = tokens.indexOf('node');
  const env = Object.fromEntries(tokens.slice(0, runner).map(token => {
    const [key = '', ...value] = token.split('=');
    if (!/^[A-Z][A-Z0-9_]*$/.test(key) || value.length === 0) throw new Error(`Unsupported command prefix: ${token}`);
    return [key, value.join('=')];
  }));
  const flags = tokens.slice(runner + 1).filter(token => !files.includes(token));
  if (!flags.includes('--test-reporter=tap')) throw new Error('Slot command must use the TAP reporter');
  const directory = mkdtempSync(join(tmpdir(), 'case-inventory-'));
  const reporter = fileURLToPath(new URL('./inventory-reporter.ts', import.meta.url));
  const result = new Map<string, string[]>();
  try {
    for (const [index, file] of files.entries()) {
      const output = join(directory, `${index}.jsonl`);
      const args = [...flags.flatMap(token => token === '--test-reporter=tap'
        ? [`--test-reporter=${reporter}`, `--test-reporter-destination=${output}`] : [token]), file];
      const run = spawnSync('node', args, { cwd: root, env: { ...process.env, ...env }, stdio: ['ignore', 'ignore', 'inherit'] });
      const lines = readFileSync(output, 'utf8').split('\n');
      if (run.status !== 0) throw new Error(`Inventory run failed (${run.status ?? run.signal}): ${file}`);
      result.set(file, lines);
    }
    return result;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
  const policy = policySchema.parse(JSON.parse(readFileSync(join(root, 'tools/trusted-admission/policy.json'), 'utf8')));
  const { scripts } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { scripts: Record<string, string> };
  const inventory: CaseInventory = { version: 1, slots: {} };
  for (const gate of policy.roster) {
    const unit = gate.kind === 'tap' ? unitExpectation(gate) : undefined;
    if (gate.kind !== 'tap' || !unit) continue;
    const script = scripts[gate.script];
    if (!script) throw new Error(`Missing ${gate.script}`);
    const { files: listed, commandDigest } = commandShape(script);
    const records = measure(root, script, listed);
    const files: CaseInventory['slots'][string]['files'] = {};
    const totals = { counted: 0, skipped: 0, todo: 0 };
    for (const file of listed) {
      const entry = fileRecords(root, file, records.get(file) ?? []);
      files[file] = entry;
      totals.counted += entry.counted.length;
      totals.skipped += entry.skipped;
      totals.todo += entry.todo;
    }
    // Reconcile with the gate exactly as the host slot report does (conditional guest cases skip on a host).
    if (totals.counted !== gate.minimum || totals.skipped !== unit.skipped || totals.todo !== 0) {
      throw new Error(`${gate.slot} inventory ${JSON.stringify(totals)} does not reconcile with minimum ${gate.minimum} skipped ${unit.skipped}`);
    }
    inventory.slots[gate.slot] = { script: gate.script, commandDigest, files };
    console.log(`${gate.slot}: ${totals.counted} counted, ${totals.skipped} skipped in ${listed.length} files`);
  }
  writeFileSync(join(root, inventoryPath), JSON.stringify(inventorySchema.parse(inventory), null, 1) + '\n');
}
