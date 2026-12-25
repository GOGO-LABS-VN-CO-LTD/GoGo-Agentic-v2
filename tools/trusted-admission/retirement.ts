import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { v2UnitShard } from '../ci-shards.ts';
import { isProtectedCaseLabel, unitExpectation, type Policy } from './contract.ts';
import { pilotCasesForGate } from './temporal-pilot.ts';

/**
 * #578 standing retirement rule (Owner 2026-12-25). A V2 unit slot may lower its minimum by at most the counted cases
 * of whole test files that the candidate deletes together with a production module they import. The counts come from a
 * protected measurement of the evaluated base (each deleted file run alone with the slot's own command), never from data
 * the candidate or an earlier PR wrote. The append-only ledger keeps the retired names banned for every later PR.
 */

type Entry = { readonly mode: string; readonly oid: string };
export type Tree = ReadonlyMap<string, Entry>;
export interface RetirementTrees { readonly control: Tree; readonly base: Tree; readonly mergeBase: Tree; readonly candidate: Tree }

export const ledgerPath = 'tools/trusted-admission/retired-cases.json';
const packagePath = 'package.json';
const name = z.string().min(1).max(4096);
const oid = z.string().regex(/^[0-9a-f]{40}$/);
const testFile = /^test\/(?:[\w.-]+\/)*[\w.-]+\.test\.ts$/;

const ledgerEntry = z.strictObject({ slot: z.string().min(1), file: z.string().regex(testFile), blob: oid, cases: z.array(name).min(1) });
export const ledgerSchema = z.strictObject({ version: z.literal(1), retired: z.array(ledgerEntry) });
export type LedgerEntry = z.infer<typeof ledgerEntry>;

/** What one test file reports when it runs alone: counted = every non-suite pass that is not SKIP or TODO. */
export interface FileMeasurement { readonly counted: readonly string[]; readonly skipped: number; readonly todo: number }
/** Measure `files` of the evaluated base with the slot command `script`; undefined when the run cannot be trusted. */
export type MeasureBase = (script: string, files: readonly string[]) => ReadonlyMap<string, FileMeasurement> | undefined;

export interface SlotCut {
  readonly slot: string;
  readonly count: number;
  readonly names: readonly string[];
  readonly measurementDigest: string;
  readonly proofDigest: string;
  readonly entries: readonly LedgerEntry[];
}
export interface Resolution { readonly cuts: readonly SlotCut[]; readonly bans: ReadonlyMap<string, readonly string[]> }

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const sha256 = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');

/** A path is free in the tree only when neither it nor anything below it exists (blob, link, gitlink or directory). */
export function occupies(tree: Tree, path: string): boolean {
  if (tree.has(path)) return true;
  const prefix = `${path}/`;
  for (const key of tree.keys()) if (key.startsWith(prefix)) return true;
  return false;
}

/** The file list of an explicit slot command and the digest of everything else in it (runner, flags, env). */
export function commandShape(script: string): { files: string[]; commandDigest: string } {
  const tokens = script.split(' ');
  return { files: tokens.filter(token => testFile.test(token)), commandDigest: sha256(tokens.filter(token => !testFile.test(token))) };
}

function json(tree: Tree, path: string, readBlob: (oid: string) => Buffer): unknown {
  const entry = tree.get(path);
  if (!entry) return undefined;
  if (entry.mode !== '100644') throw new Error(`${path} must be a regular Git blob`);
  return JSON.parse(decoder.decode(readBlob(entry.oid)));
}

function scripts(tree: Tree, readBlob: (oid: string) => Buffer): Record<string, unknown> | undefined {
  try {
    const value = (json(tree, packagePath, readBlob) as { scripts?: unknown } | undefined)?.scripts;
    return typeof value === 'object' && value !== null ? value as Record<string, unknown> : undefined;
  } catch { return undefined; }
}

export function readLedger(tree: Tree, readBlob: (oid: string) => Buffer): LedgerEntry[] {
  const value = json(tree, ledgerPath, readBlob);
  return value === undefined ? [] : ledgerSchema.parse(value).retired;
}

function same(a: Entry | undefined, b: Entry | undefined) {
  return a !== undefined && b !== undefined && a.mode === b.mode && a.oid === b.oid;
}

/** The same regular blob in the protected control revision, the target tip and the merge base. */
function protectedBlob(trees: RetirementTrees, path: string): Entry | undefined {
  const entry = trees.control.get(path);
  return entry?.mode === '100644' && same(entry, trees.base.get(path)) && same(entry, trees.mergeBase.get(path)) ? entry : undefined;
}

const require = createRequire(import.meta.url);
const typescript = () => require('typescript') as typeof import('typescript');
const relative = (from: string, specifier: string) => {
  if (!/^\.\.?\//.test(specifier)) return undefined;
  const resolved = posix.normalize(posix.join(posix.dirname(from), specifier));
  return resolved.startsWith('../') ? undefined : resolved;
};

/** Relative modules a test file imports for a value (not `import type`), resolved against the base tree. */
export function valueImports(path: string, source: string): string[] {
  const ts = typescript();
  const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS);
  const modules: string[] = [];
  for (const statement of file.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
    const clause = statement.importClause;
    const bindings = clause?.namedBindings;
    const value = !clause || (!clause.isTypeOnly && (clause.name !== undefined || bindings === undefined ||
      ts.isNamespaceImport(bindings) || bindings.elements.length === 0 || bindings.elements.some(element => !element.isTypeOnly)));
    const resolved = value ? relative(path, statement.moduleSpecifier.text) : undefined;
    if (resolved) modules.push(resolved);
  }
  return modules;
}

/**
 * F-07: a module without an own value declaration (function, class, variable or enum) that forwards to a module still
 * present in the candidate is a re-export: its implementation survives, so it is no witness.
 */
export function forwardsToSurvivor(path: string, source: string, candidate: Tree): boolean {
  const ts = typescript();
  const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS);
  const declare = (node: import('typescript').Node) =>
    ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some(modifier => modifier.kind === ts.SyntaxKind.DeclareKeyword);
  const ownValue = file.statements.some(statement => !declare(statement) && (ts.isFunctionDeclaration(statement) ||
    ts.isClassDeclaration(statement) || ts.isVariableStatement(statement) || ts.isEnumDeclaration(statement)));
  if (ownValue) return false;
  const survives = (specifier: import('typescript').Expression | undefined) => {
    const target = specifier && ts.isStringLiteral(specifier) ? relative(path, specifier.text) : undefined;
    return target !== undefined && occupies(candidate, target);
  };
  const imported = new Set<string>();
  for (const statement of file.statements) {
    if (!ts.isImportDeclaration(statement) || !survives(statement.moduleSpecifier)) continue;
    const clause = statement.importClause;
    if (!clause || clause.isTypeOnly) continue;
    if (clause.name) imported.add(clause.name.text);
    const bindings = clause.namedBindings;
    if (!bindings) continue;
    if (ts.isNamespaceImport(bindings)) imported.add(bindings.name.text);
    else for (const element of bindings.elements) if (!element.isTypeOnly) imported.add(element.name.text);
  }
  return file.statements.some(statement => {
    if (ts.isExportAssignment(statement)) {
      let value = statement.expression;
      while (ts.isParenthesizedExpression(value) || ts.isAsExpression(value) || ts.isSatisfiesExpression(value) ||
          ts.isNonNullExpression(value) || ts.isPropertyAccessExpression(value) || ts.isElementAccessExpression(value)) value = value.expression;
      return ts.isIdentifier(value) && imported.has(value.text);
    }
    if (!ts.isExportDeclaration(statement) || statement.isTypeOnly) return false;
    const clause = statement.exportClause;
    if (!clause || ts.isNamespaceExport(clause)) return survives(statement.moduleSpecifier);
    return clause.elements.some(element => !element.isTypeOnly && (statement.moduleSpecifier
      ? survives(statement.moduleSpecifier) : imported.has((element.propertyName ?? element.name).text)));
  });
}

/** Lines that identify an implementation: trimmed, at least 10 characters, not an import. */
const implementationLines = (source: string) => new Set(source.split('\n').map(line => line.trim())
  .filter(line => line.length >= 10 && !line.startsWith('import ')));

/**
 * F-07: a changed `src/` or `tools/` TypeScript file of the candidate that carries at least half of the module's
 * implementation lines is an (edited) move or rename, as Git's default rename threshold would read it.
 */
function movedTo(trees: RetirementTrees, source: string, readBlob: (oid: string) => Buffer): string | undefined {
  const lines = implementationLines(source);
  if (lines.size === 0) return undefined;
  for (const [path, entry] of trees.candidate) {
    if (!/^(?:src|tools)\/.+\.ts$/.test(path) || trees.base.get(path)?.oid === entry.oid ||
        (entry.mode !== '100644' && entry.mode !== '100755')) continue;
    let shared = 0;
    for (const line of implementationLines(decoder.decode(readBlob(entry.oid)))) if (lines.has(line)) shared++;
    if (shared * 2 >= lines.size) return path;
  }
  return undefined;
}

/**
 * Production witnesses of one deleted test file: imported modules under src/ or tools/ that are the same blob in the
 * three protected trees, gone from the candidate (path and below), not moved or renamed (same blob anywhere, or a changed
 * file with most of its lines) and not a mere re-export of a surviving module.
 */
function witnesses(trees: RetirementTrees, path: string, source: string, readBlob: (oid: string) => Buffer) {
  const candidateBlobs = new Set([...trees.candidate.values()].map(entry => entry.oid));
  return [...new Set(valueImports(path, source))].sort().flatMap(module => {
    const entry = /^(?:src|tools)\/.+\.ts$/.test(module) ? protectedBlob(trees, module) : undefined;
    if (!entry || occupies(trees.candidate, module) || candidateBlobs.has(entry.oid)) return [];
    const text = decoder.decode(readBlob(entry.oid));
    return forwardsToSurvivor(module, text, trees.candidate) || movedTo(trees, text, readBlob) ? [] : [{ path: module, blob: entry.oid }];
  });
}

export interface ProtectedNames { (slot: string, name: string): boolean }

/** Retirements Git and the base measurement prove for each V2 unit slot of the protected roster. */
function derive(trees: RetirementTrees, readBlob: (oid: string) => Buffer, slots: readonly { slot: string; script: string }[],
  isProtected: ProtectedNames, measure: MeasureBase | undefined): SlotCut[] {
  const before = scripts(trees.control, readBlob);
  const base = scripts(trees.base, readBlob);
  const after = scripts(trees.candidate, readBlob);
  if (!before || !base || !after || !measure) return [];
  const cuts: SlotCut[] = [];
  for (const { slot, script } of slots) {
    const protectedCommand = before[script];
    const candidateCommand = after[script];
    if (typeof protectedCommand !== 'string' || typeof candidateCommand !== 'string' || base[script] !== protectedCommand) continue;
    const { files, commandDigest } = commandShape(protectedCommand);
    const deleted = files.filter(file => !occupies(trees.candidate, file));
    if (deleted.length === 0) continue;
    // The candidate command is the protected command with exactly the deleted files removed, nothing else changed.
    const expected = protectedCommand.split(' ').filter(token => !deleted.includes(token)).join(' ');
    if (candidateCommand !== expected || new Set(files).size !== files.length) continue;
    const sorted = [...deleted].sort();
    const blobs = sorted.map(file => protectedBlob(trees, file));
    if (blobs.some(entry => entry === undefined)) continue;
    let found: { path: string; blob: string }[][];
    try { found = sorted.map((file, index) => witnesses(trees, file, decoder.decode(readBlob(blobs[index]!.oid)), readBlob)); } catch { continue; }
    if (found.some(list => list.length === 0)) continue;
    const measured = measure(protectedCommand, sorted);
    if (!measured) continue;
    const entries: LedgerEntry[] = [];
    const proof: unknown[] = [];
    for (const [index, file] of sorted.entries()) {
      const result = measured.get(file);
      if (!result || result.skipped !== 0 || result.todo !== 0 || result.counted.length === 0 ||
          new Set(result.counted).size !== result.counted.length || result.counted.some(name => isProtected(slot, name))) break;
      entries.push({ slot, file, blob: blobs[index]!.oid, cases: [...result.counted] });
      proof.push({ file, blob: blobs[index]!.oid, cases: result.counted, witnesses: found[index] });
    }
    // Every deleted file of the slot must earn credit, or the slot earns none.
    if (entries.length !== deleted.length) continue;
    const names = entries.flatMap(entry => entry.cases);
    if (new Set(names).size !== names.length) continue;
    cuts.push({
      slot, count: names.length, names, entries,
      measurementDigest: sha256([slot, script, commandDigest, sorted.map(file => [file, measured.get(file)])]),
      proofDigest: sha256([slot, script, commandDigest, proof]),
    });
  }
  return cuts;
}

/**
 * F-04: every retired name of the slot stays banned, with no exemption. A surviving file that reports a retired name is
 * caught by the retiring PR's own guest run (the ban binds that gate), so an exemption is never needed afterwards.
 */
export function bannedNames(entries: readonly LedgerEntry[], slot: string): string[] {
  return [...new Set(entries.filter(entry => entry.slot === slot).flatMap(entry => entry.cases))];
}

/**
 * Resolve the cuts and the standing bans for one evaluation. The candidate ledger must equal its merge-base ledger with
 * exactly the derived entries appended, so a branch behind the tip is not read as a removal and a credit cannot be
 * claimed twice. Bans come from the target ledger plus the derived entries, whether or not the policy changed.
 */
export function resolveRetirements(trees: RetirementTrees, readBlob: (oid: string) => Buffer,
  slots: readonly { slot: string; script: string }[], isProtected: ProtectedNames, measure: MeasureBase | undefined): Resolution {
  const units = slots.filter(({ slot }) => v2UnitShard(slot) !== undefined);
  const cuts = derive(trees, readBlob, units, isProtected, measure);
  const derived = cuts.flatMap(cut => cut.entries);
  const origin = readLedger(trees.mergeBase, readBlob);
  const candidate = readLedger(trees.candidate, readBlob);
  if (sha256(candidate) !== sha256([...origin, ...derived])) {
    throw new Error('Retired case ledger must append exactly the derived retirements to the merge-base ledger');
  }
  const target = readLedger(trees.base, readBlob);
  const known = new Set(target.map(entry => sha256(entry)));
  const ledger = [...target, ...derived.filter(entry => !known.has(sha256(entry)))];
  const bans = new Map<string, string[]>();
  for (const { slot } of units) {
    const names = bannedNames(ledger, slot);
    if (names.length > 0) bans.set(slot, names);
  }
  return { cuts, bans };
}

/** The protected-name test of a policy: conditional, required and pilot cases of any gate, and the case registry. */
export function protectedNamesOf(policy: Policy): ProtectedNames {
  const names = new Set(policy.roster.flatMap(gate => gate.kind !== 'tap' ? [] : [
    ...(gate.conditionalCases ?? []), ...(gate.requiredCases ?? []), ...(gate.requiredCase ? [gate.requiredCase] : []),
    ...(gate.pilotCases ?? []), ...(pilotCasesForGate(gate) ?? []), ...(unitExpectation(gate)?.conditionalCases ?? []),
  ]));
  return (_slot, name) => names.has(name) || isProtectedCaseLabel(name);
}

const unitSlots = (active: Policy) =>
  active.roster.flatMap(gate => gate.kind === 'tap' && v2UnitShard(gate.slot) ? [{ slot: gate.slot, script: gate.script }] : []);

/** The one resolver TA (`inspect`) and Guest-like call, with the active protected policy and the base measurement. */
export function resolvePolicyRetirements(trees: RetirementTrees, readBlob: (oid: string) => Buffer, active: Policy,
  measure: MeasureBase | undefined): Resolution {
  return resolveRetirements(trees, readBlob, unitSlots(active), protectedNamesOf(active), measure);
}

/** Retirements Git proves for the candidate, without the ledger check (retire-ledger.ts writes the ledger from them). */
export function derivePolicyRetirements(trees: RetirementTrees, readBlob: (oid: string) => Buffer, active: Policy,
  measure: MeasureBase | undefined): SlotCut[] {
  return derive(trees, readBlob, unitSlots(active), protectedNamesOf(active), measure);
}

/** CI measures the checkout with both its own retirements and the event target's standing bans. */
export function checkoutBans(root: string, slot: string, target?: string): string[] {
  const path = join(root, ledgerPath);
  const entries = existsSync(path) ? ledgerSchema.parse(JSON.parse(readFileSync(path, 'utf8'))).retired : [];
  if (target) {
    if (!oid.safeParse(target).success) throw new Error('Invalid retirement target SHA');
    const git = (...args: string[]) => execFileSync('git', args, { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    // Before the ledger was introduced, a valid target tree had no entries.
    if (git('ls-tree', target, '--', ledgerPath).trim()) {
      entries.push(...ledgerSchema.parse(JSON.parse(git('show', `${target}:${ledgerPath}`))).retired);
    }
  }
  return bannedNames(entries, slot);
}

const record = z.strictObject({ outcome: z.enum(['pass', 'fail']), name: z.string(), nesting: z.number().int().nonnegative(),
  file: z.string().optional(), suite: z.boolean(), skip: z.boolean(), todo: z.boolean() });

/**
 * Count one file's reporter records like the unit TAP parser. The file ran alone, so every record belongs to it,
 * including cases registered through an imported helper.
 */
export function fileMeasurement(lines: readonly string[]): FileMeasurement | undefined {
  const counted: string[] = [];
  let skipped = 0;
  let todo = 0;
  for (const line of lines) {
    if (!line) continue;
    const event = record.parse(JSON.parse(line));
    if (event.outcome === 'fail') return undefined;
    if (event.suite) continue;
    if (event.todo) todo++;
    else if (event.skip) skipped++;
    else counted.push(event.name);
  }
  return { counted, skipped, todo };
}

// Leave at least four of the controller's eight minutes for other work.
const measurementBudgetMs = 240_000;
const codeRoot = fileURLToPath(new URL('../..', import.meta.url));

/**
 * F-05: measure deleted files on the evaluated base commit. The base tree is exported from Git into a temporary
 * directory, linked to the protected code's node_modules, and each file runs alone with the slot command's env prefix,
 * runner and flags, a fresh HOME and no inherited credentials. Results are cached in the process per repository, commit,
 * command and file, so re-inspections reuse them.
 */
const measured = new Map<string, FileMeasurement | null>();
export function gitBaseMeasurer(repository: string, commit: string, budgetMs = measurementBudgetMs): MeasureBase {
  const cache = measured;
  let deadline: number | undefined;
  return (script, files) => {
    const key = (file: string) => `${repository}\0${commit}\0${script}\0${file}`;
    const missing = files.filter(file => !cache.has(key(file)));
    if (missing.length > 0) {
      const end = deadline ??= Date.now() + Math.min(budgetMs, measurementBudgetMs);
      const remaining = () => {
        const ms = end - Date.now();
        if (ms <= 0) throw new Error('Retirement measurement budget exhausted');
        return ms;
      };
      const tokens = script.split(' ');
      const runner = tokens.indexOf('node');
      const prefix = tokens.slice(0, runner);
      if (runner < 0 || prefix.some(token => !/^[A-Z][A-Z0-9_]*=[^ ]*$/.test(token))) return undefined;
      const all = commandShape(script).files;
      const flags = tokens.slice(runner + 1).filter(token => !all.includes(token));
      if (!flags.includes('--test-reporter=tap')) return undefined;
      const directory = mkdtempSync(join(tmpdir(), 'ta-retire-'));
      try {
        const tree = join(directory, 'tree');
        const home = join(directory, 'home');
        mkdirSync(tree);
        mkdirSync(home);
        const archive = spawnSync('git', ['-C', repository, 'archive', '--format=tar', `--output=${join(directory, 'tree.tar')}`, commit],
          { timeout: remaining(), killSignal: 'SIGKILL' });
        if (archive.status !== 0 || spawnSync('tar', ['-xf', join(directory, 'tree.tar'), '-C', tree],
          { timeout: remaining(), killSignal: 'SIGKILL' }).status !== 0) return undefined;
        symlinkSync(join(codeRoot, 'node_modules'), join(tree, 'node_modules'), 'dir');
        const env: Record<string, string> = { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: home, TMPDIR: tmpdir(),
          npm_config_update_notifier: 'false' };
        for (const token of prefix) {
          const [variable = '', ...value] = token.split('=');
          env[variable] = value.join('=');
        }
        const reporter = fileURLToPath(new URL('./inventory-reporter.ts', import.meta.url));
        const output = (index: number) => join(directory, `${index}.jsonl`);
        const commands = missing.map((file, index) => [...flags.flatMap(token => token === '--test-reporter=tap'
          ? [`--test-reporter=${reporter}`, `--test-reporter-destination=${output(index)}`] : [token]), file]);
        const worker = fileURLToPath(new URL('./measure-files.ts', import.meta.url));
        const run = spawnSync(process.execPath, [worker], { cwd: tree, env, input: JSON.stringify({ commands, deadline: end - 1000 }),
          timeout: remaining(), killSignal: 'SIGKILL' });
        if (run.status !== 0) return undefined;
        const batch = missing.map((_, index) => fileMeasurement(readFileSync(output(index), 'utf8').split('\n')));
        remaining();
        for (const [index, file] of missing.entries()) cache.set(key(file), batch[index] ?? null);
      } catch {
        return undefined;
      } finally {
        rmSync(directory, { recursive: true, force: true });
      }
    }
    const results = new Map<string, FileMeasurement>();
    for (const file of files) {
      const result = cache.get(key(file));
      if (!result) return undefined;
      results.set(file, result);
    }
    return results;
  };
}
