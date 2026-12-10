// Issue #426: measure what a slot's TAP actually contains and print the exact roster edits, so
// minimums and protected names are derived from a run instead of counted by hand. Raise-only: a
// lower count is reported as a failure, never as a suggestion to lower the minimum.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { integrationShards } from './ci-shards.ts';
import { policySchema, type Policy } from './trusted-admission/contract.ts';
import { protectedPilotCases } from './trusted-admission/temporal-pilot.ts';

type Gate = Extract<Policy['roster'][number], { kind: 'tap' }>;
export type SlotReport = { slot: string; minimum: number; observed: number | undefined; failed: number | undefined;
  missingRequired: string[]; unprotectedTopLevel: string[]; problems: string[]; edits: string[] };

const unescape = (value: string) => value.replaceAll('\\#', '#');

function topLevelNames(lines: readonly string[]): string[] {
  return lines.flatMap(line => {
    const match = /^(?:ok|not ok) \d+ - (.+)$/.exec(line);
    return match?.[1] ? [unescape(match[1].replace(/ # (?:SKIP|TODO).*$/iu, ''))] : [];
  });
}

function directNames(lines: readonly string[], title: string): { names: string[]; failed: number } | undefined {
  let inside = false;
  const names: string[] = [];
  let failed = 0;
  for (const line of lines) {
    if (unescape(line) === `# Subtest: ${title}`) { inside = true; continue; }
    if (!inside) continue;
    if (/^(?:ok|not ok) \d+ - /.test(line)) return { names, failed };
    const direct = /^ {4}(ok|not ok) \d+ - (.+)$/.exec(line);
    if (!direct) continue;
    if (direct[1] !== 'ok' || / # (?:SKIP|TODO)/iu.test(direct[2] ?? '')) failed++;
    names.push(unescape((direct[2] ?? '').replace(/ # (?:SKIP|TODO).*$/iu, '')));
  }
  return inside ? { names, failed } : undefined;
}

export function slotReport(gate: Gate, tap: string): SlotReport {
  const lines = tap.split(/\r?\n/u);
  const report: SlotReport = { slot: gate.slot, minimum: gate.minimum, observed: undefined, failed: undefined,
    missingRequired: [], unprotectedTopLevel: [], problems: [], edits: [] };
  const pilot = protectedPilotCases(gate.slot);
  let names: string[];
  if (pilot) {
    const protectedNames = gate.pilotCases ?? pilot;
    names = topLevelNames(lines);
    report.failed = lines.filter(line => /^not ok \d+ - /.test(line) || /^ok \d+ - .* # (?:SKIP|TODO)/iu.test(line)).length;
    report.missingRequired = protectedNames.filter(name => names.filter(entry => entry === name).length !== 1);
    report.unprotectedTopLevel = names.filter(name => !protectedNames.includes(name));
    for (const name of report.unprotectedTopLevel) {
      report.edits.push(`tools/trusted-admission/policy.json: add '${name}' to the ${gate.slot} protected list`);
    }
  } else {
    const suite = directNames(lines, gate.title);
    if (!suite) {
      report.problems.push(`named suite '${gate.title}' not found in the TAP log`);
      return report;
    }
    names = suite.names;
    report.failed = suite.failed;
    const required = [...(gate.requiredCase ? [gate.requiredCase] : []), ...(gate.requiredCases ?? [])];
    report.missingRequired = required.filter(name => names.filter(entry => entry === name).length !== 1);
  }
  report.observed = names.length;
  if (report.failed > 0) report.problems.push(`${report.failed} direct case(s) failed, skipped or are TODO`);
  for (const name of report.missingRequired) report.problems.push(`required case missing or duplicated: ${name}`);
  if (report.observed < gate.minimum) {
    report.problems.push(`observed ${report.observed} direct cases, below the minimum ${gate.minimum}; a case was lost`);
  } else if (report.observed > gate.minimum) {
    report.edits.push(`tools/trusted-admission/policy.json and tools/ci-shards.ts: raise ${gate.slot} minimum ${gate.minimum} -> ${report.observed}`);
  }
  return report;
}

/** Roster and CI shard registry must describe each integration slot identically. */
export function registryProblems(policy: Policy, shards: typeof integrationShards): string[] {
  const problems: string[] = [];
  for (const shard of shards) {
    const gate = policy.roster.find(entry => entry.slot === shard.name);
    if (!gate) { problems.push(`${shard.name} is in ci-shards.ts but not in policy.json`); continue; }
    // The launcher shard is gated by its own workflow step; every other shard must carry a minimum.
    if (shard.kind === 'launcher') continue;
    if (!('minimum' in shard)) { problems.push(`${(shard as { name: string }).name} has no minimum in ci-shards.ts`); continue; }
    if (gate.kind !== 'tap') { problems.push(`${shard.name} is not a TAP slot in policy.json`); continue; }
    const optional = (value: unknown) => JSON.stringify(value);
    const fields: [string, unknown, unknown][] = [
      ['script', shard.script, gate.script], ['title', shard.title, gate.title], ['minimum', shard.minimum, gate.minimum],
      ['requiredCase', optional('requiredCase' in shard ? shard.requiredCase : undefined), optional(gate.requiredCase)],
      ['requiredCases', optional('requiredCases' in shard ? shard.requiredCases : undefined), optional(gate.requiredCases)],
    ];
    for (const [field, left, right] of fields) {
      if (left !== right) problems.push(`${shard.name} ${field} differs: ci-shards.ts=${String(left)} policy.json=${String(right)}`);
    }
  }
  for (const gate of policy.roster) {
    if (gate.slot.startsWith('integration-') && !shards.some(shard => shard.name === gate.slot)) {
      problems.push(`${gate.slot} is in policy.json but not in ci-shards.ts`);
    }
  }
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const policy = policySchema.parse(JSON.parse(readFileSync(new URL('./trusted-admission/policy.json', import.meta.url), 'utf8')));
  const [slot, file] = process.argv.slice(2);
  if (!slot) {
    const problems = registryProblems(policy, integrationShards);
    for (const problem of problems) console.error(`check:slots: ${problem}`);
    if (problems.length > 0) process.exit(1);
    console.log(`check:slots: ${integrationShards.length} integration slots agree between ci-shards.ts and policy.json`);
    process.exit(0);
  }
  const gate = policy.roster.find(entry => entry.slot === slot);
  if (gate?.kind !== 'tap' || !file) {
    console.error('Usage: slot-report.ts [<slot> <tap-log>]  (no arguments: registry consistency check)');
    process.exit(2);
  }
  const report = slotReport(gate, readFileSync(file, 'utf8'));
  console.log(JSON.stringify(report, null, 2));
  // Owner 2026-12-10: the minimum covers every observed case. A pending raise fails like a lost case.
  for (const edit of report.edits) console.error(`::error::${slot}: ${edit}`);
  process.exit(report.problems.length > 0 ? 1 : report.edits.length > 0 ? 3 : 0);
}
