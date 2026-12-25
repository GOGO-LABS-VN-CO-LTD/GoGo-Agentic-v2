// Issue #426: measure what a slot's TAP actually contains and print the exact roster edits, so
// minimums and protected names are derived from a run instead of counted by hand. Raise-only: a
// lower count is reported as a failure, never as a suggestion to lower the minimum.
import { globSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { integrationShards, v2UnitShards, verificationShard } from './ci-shards.ts';
import { policySchema, unitExpectation, type Policy } from './trusted-admission/contract.ts';
import { observeSuite } from './trusted-admission/gate.ts';
import { requireObservation } from './trusted-admission/verify.ts';
import { retiredCaseRules, retiredCasesForScripts } from './trusted-admission/retired-cases.ts';
import { pilotCasesForGate } from './trusted-admission/temporal-pilot.ts';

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

/** `retiredCases`: names of a protected retirement the measured command no longer runs (retired-cases.ts). */
export function slotReport(gate: Gate, tap: string, retiredCases?: readonly string[]): SlotReport {
  const lines = tap.split(/\r?\n/u);
  const report: SlotReport = { slot: gate.slot, minimum: gate.minimum, observed: undefined, failed: undefined,
    missingRequired: [], unprotectedTopLevel: [], problems: [], edits: [] };
  const unit = unitExpectation(gate);
  if (unit) {
    try {
      const observation = observeSuite(retiredCases?.length ? { ...gate, retiredCases: [...retiredCases] } : gate, tap);
      if (observation.kind !== 'tap') throw new Error('Expected V2 unit TAP observation');
      const conditionalPassed = observation.conditionalPassed ?? 0;
      report.observed = observation.directPassed - conditionalPassed;
      const skipped = observation.skipped + conditionalPassed;
      if (skipped !== unit.skipped) report.problems.push(`skipped ${unit.skipped} -> ${skipped}`);
      report.failed = observation.failed;
      if (report.observed > gate.minimum) {
        report.edits.push(`tools/trusted-admission/policy.json and tools/ci-shards.ts: raise ${gate.slot} minimum ${gate.minimum} -> ${report.observed}`);
      } else if (report.observed < gate.minimum) {
        report.problems.push(`minimum ${gate.minimum} -> ${report.observed}`);
      }
      if (report.problems.length === 0 && report.edits.length === 0) {
        requireObservation(observation, gate, gate.script, 'host');
      }
    } catch (error) {
      report.problems.push(error instanceof Error ? error.message : String(error));
    }
    return report;
  }
  const protectedNames = pilotCasesForGate(gate);
  let names: string[];
  if (protectedNames) {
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

/** Roster and CI shard registry must describe each V2 unit and integration slot identically. */
export function registryProblems(policy: Policy, shards: typeof integrationShards): string[] {
  const problems: string[] = [];
  const counted = [...v2UnitShards, ...shards];
  for (const shard of counted) {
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
    if (shard.kind === 'unit') {
      const expectation = unitExpectation(gate);
      fields.push(['skipped', shard.skipped, expectation?.skipped],
        ['conditionalCases', optional(shard.conditionalCases), optional(expectation?.conditionalCases)]);
    }
    for (const [field, left, right] of fields) {
      if (left !== right) problems.push(`${shard.name} ${field} differs: ci-shards.ts=${String(left)} policy.json=${String(right)}`);
    }
  }
  for (const gate of policy.roster) {
    if (gate.slot.startsWith('integration-') && !counted.some(shard => shard.name === gate.slot)) {
      problems.push(`${gate.slot} is in policy.json but not in ci-shards.ts`);
    }
  }
  return problems;
}

const offlineTest = 'V2_PG_IT=0 V2_G5_WORKSPACE_IT=0 V2_TEMPORAL_IT=0 V2_TEMPORAL_UNIT=0 node --import tsx --test ';

export function unitPartitionProblems(scripts: Record<string, string>, cwd: string): string[] {
  const problems: string[] = [];
  const full = scripts.check?.split(' && ') ?? [];
  const verify = full.filter(command => command !== 'npm test').join(' && ');
  if (full.filter(command => command === 'npm test').length !== 1 ||
      !verify.endsWith(' && npm run build && npm run check:build') || scripts[verificationShard.script] !== verify) {
    problems.push(`${verificationShard.script} must match npm run check with only the unit invocation removed`);
  }
  const files = (name: string, reporter: boolean) => {
    const prefix = offlineTest + (reporter ? '--test-reporter=tap ' : '') + '--test-concurrency=1 ';
    const script = scripts[name];
    const paths = script?.startsWith(prefix) ? script.slice(prefix.length).split(/ +/) : [];
    if (!paths.length || paths.some(path => !/^test\/(?:[\w-]+\/)*(?:[\w-]+|\*)\.test\.ts$/.test(path))) {
      problems.push(`${name} must run the offline test command with explicit test paths or file globs`);
      return [];
    }
    return paths.flatMap(path => {
      const matches = globSync(path, { cwd });
      if (!matches.length) problems.push(`${name} test path matches no files: ${path}`);
      return matches;
    });
  };
  // The legacy full entry point supplies the inventory independently of the partition.
  const expected = new Set<string>();
  for (const file of files('test', false)) {
    if (expected.has(file)) problems.push(`npm test duplicated file: ${file}`);
    expected.add(file);
  }
  const counts = new Map<string, number>();
  for (const file of v2UnitShards.flatMap(({ script }) => files(script, true))) {
    counts.set(file, (counts.get(file) ?? 0) + 1);
  }
  for (const file of expected) {
    if (!counts.has(file)) problems.push(`V2 unit partition missing file: ${file}`);
  }
  for (const [file, count] of counts) {
    if (!expected.has(file)) problems.push(`V2 unit partition unexpected file: ${file}`);
    if (count > 1) problems.push(`V2 unit partition duplicated file: ${file}`);
  }
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const policy = policySchema.parse(JSON.parse(readFileSync(new URL('./trusted-admission/policy.json', import.meta.url), 'utf8')));
  const [slot, file] = process.argv.slice(2);
  if (!slot) {
    const { scripts } = JSON.parse(readFileSync('package.json', 'utf8')) as { scripts: Record<string, string> };
    const problems = [...registryProblems(policy, integrationShards), ...unitPartitionProblems(scripts, process.cwd())];
    for (const problem of problems) console.error(`check:slots: ${problem}`);
    if (problems.length > 0) process.exit(1);
    console.log(`check:slots: ${integrationShards.length} integration slots and ${v2UnitShards.length} V2 unit slots agree; unit file partition matches npm test`);
    process.exit(0);
  }
  const gate = policy.roster.find(entry => entry.slot === slot);
  if (gate?.kind !== 'tap' || !file) {
    console.error('Usage: slot-report.ts [<slot> <tap-log>]  (no arguments: registry consistency check)');
    process.exit(2);
  }
  // Only a slot with a protected retirement rule reads the measured checkout's package.json.
  const retiredCases = retiredCaseRules.some(rule => rule.slot === gate.slot) ? retiredCasesForScripts(gate,
    (JSON.parse(readFileSync('package.json', 'utf8')) as { scripts: Record<string, unknown> }).scripts) : undefined;
  const report = slotReport(gate, readFileSync(file, 'utf8'), retiredCases);
  console.log(JSON.stringify(report, null, 2));
  // Owner 2026-12-10: the minimum covers every observed case. A pending raise fails like a lost case.
  for (const problem of report.problems) console.error(`::error::${slot}: ${problem}`);
  for (const edit of report.edits) console.error(`::error::${slot}: ${edit}`);
  process.exit(report.problems.length > 0 ? 1 : report.edits.length > 0 ? 3 : 0);
}
