import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, posix } from 'node:path';
import { z } from 'zod';
import { v2UnitShard } from '../ci-shards.ts';
import { isProtectedCaseLabel, unitExpectation, type Policy } from './contract.ts';
import { pilotCasesForGate } from './temporal-pilot.ts';

/**
 * #578 standing retirement rule (Owner 2026-12-25). A V2 unit slot may lower its minimum by exactly the counted cases
 * of whole test files that the candidate deletes together with a production module they import. The protected base
 * supplies the per-file case inventory and the append-only ledger of retired names; the candidate supplies only Git
 * objects. Every input is a blob of a protected tree, so every protected caller reproduces the same result.
 */

type Entry = { readonly mode: string; readonly oid: string };
export type Tree = ReadonlyMap<string, Entry>;
export interface RetirementTrees { readonly control: Tree; readonly base: Tree; readonly mergeBase: Tree; readonly candidate: Tree }

export const inventoryPath = 'tools/trusted-admission/case-inventory.json';
export const ledgerPath = 'tools/trusted-admission/retired-cases.json';
const packagePath = 'package.json';
const name = z.string().min(1).max(4096);
const oid = z.string().regex(/^[0-9a-f]{40}$/);
const testFile = /^test\/(?:[\w.-]+\/)*[\w.-]+\.test\.ts$/;
const count = z.number().int().nonnegative();

export const inventorySchema = z.strictObject({
  version: z.literal(1),
  slots: z.record(z.string(), z.strictObject({
    script: z.string().min(1),
    commandDigest: z.string().regex(/^[0-9a-f]{64}$/),
    files: z.record(z.string().regex(testFile), z.strictObject({
      blob: oid, counted: z.array(name), skipped: count, todo: count,
    })),
  })),
});
export type CaseInventory = z.infer<typeof inventorySchema>;

const ledgerEntry = z.strictObject({ slot: z.string().min(1), file: z.string().regex(testFile), blob: oid, cases: z.array(name).min(1) });
export const ledgerSchema = z.strictObject({ version: z.literal(1), retired: z.array(ledgerEntry) });
export type LedgerEntry = z.infer<typeof ledgerEntry>;

export interface SlotCut {
  readonly slot: string;
  readonly count: number;
  readonly names: readonly string[];
  readonly inventoryDigest: string;
  readonly proofDigest: string;
  readonly entries: readonly LedgerEntry[];
}
export interface Resolution { readonly cuts: readonly SlotCut[]; readonly bans: ReadonlyMap<string, readonly string[]> }

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const sha256 = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');

/** A test path is free in the tree only when neither it nor anything below it exists (blob, link, gitlink or directory). */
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

/** Relative modules a test file imports for a value (not `import type`), resolved against the base tree. */
export function valueImports(path: string, source: string): string[] {
  const ts = require('typescript') as typeof import('typescript');
  const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS);
  const modules: string[] = [];
  for (const statement of file.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
    const clause = statement.importClause;
    const bindings = clause?.namedBindings;
    const value = !clause || (!clause.isTypeOnly && (clause.name !== undefined || bindings === undefined ||
      ts.isNamespaceImport(bindings) || bindings.elements.length === 0 || bindings.elements.some(element => !element.isTypeOnly)));
    const specifier = statement.moduleSpecifier.text;
    if (!value || !/^\.\.?\//.test(specifier)) continue;
    const resolved = posix.normalize(posix.join(posix.dirname(path), specifier));
    if (!resolved.startsWith('../')) modules.push(resolved);
  }
  return modules;
}

/**
 * Production witnesses of one deleted test file: imported modules under src/ or tools/ that are the same blob in the
 * three protected trees, gone from the candidate (path and below) and not moved (their blob appears nowhere).
 */
function witnesses(trees: RetirementTrees, path: string, source: string): { path: string; blob: string }[] {
  const candidateBlobs = new Set([...trees.candidate.values()].map(entry => entry.oid));
  return [...new Set(valueImports(path, source))].sort().flatMap(module => {
    const entry = /^(?:src|tools)\/.+\.ts$/.test(module) ? protectedBlob(trees, module) : undefined;
    return entry && !occupies(trees.candidate, module) && !candidateBlobs.has(entry.oid) ? [{ path: module, blob: entry.oid }] : [];
  });
}

export interface ProtectedNames { (slot: string, name: string): boolean }

/** Retirements Git proves for each V2 unit slot of the protected roster. */
function derive(trees: RetirementTrees, readBlob: (oid: string) => Buffer, slots: readonly { slot: string; script: string }[],
  isProtected: ProtectedNames): SlotCut[] {
  const before = scripts(trees.control, readBlob);
  const after = scripts(trees.candidate, readBlob);
  if (!before || !after) return [];
  let inventory: CaseInventory | undefined;
  const loadInventory = () => inventory ??= inventorySchema.parse(json(trees.control, inventoryPath, readBlob) ?? { version: 1, slots: {} });
  const cuts: SlotCut[] = [];
  for (const { slot, script } of slots) {
    const protectedCommand = before[script];
    const candidateCommand = after[script];
    if (typeof protectedCommand !== 'string' || typeof candidateCommand !== 'string') continue;
    const { files, commandDigest } = commandShape(protectedCommand);
    const deleted = files.filter(file => !occupies(trees.candidate, file));
    if (deleted.length === 0) continue;
    // The candidate command is the protected command with exactly the deleted files removed, nothing else changed.
    const expected = protectedCommand.split(' ').filter(token => !deleted.includes(token)).join(' ');
    if (candidateCommand !== expected || new Set(files).size !== files.length) continue;
    const slotInventory = loadInventory().slots[slot];
    if (slotInventory?.script !== script || slotInventory.commandDigest !== commandDigest) continue;
    const entries: LedgerEntry[] = [];
    const proof: unknown[] = [];
    for (const file of [...deleted].sort()) {
      const entry = protectedBlob(trees, file);
      const measured = slotInventory.files[file];
      if (!entry || measured?.blob !== entry.oid || measured.skipped !== 0 || measured.todo !== 0 || measured.counted.length === 0 ||
          new Set(measured.counted).size !== measured.counted.length || measured.counted.some(name => isProtected(slot, name))) break;
      let found: { path: string; blob: string }[];
      try { found = witnesses(trees, file, decoder.decode(readBlob(entry.oid))); } catch { break; }
      if (found.length === 0) break;
      entries.push({ slot, file, blob: entry.oid, cases: [...measured.counted] });
      proof.push({ file, blob: entry.oid, cases: measured.counted, witnesses: found });
    }
    // Every deleted file of the slot must earn credit, or the slot earns none.
    if (entries.length !== deleted.length) continue;
    const names = entries.flatMap(entry => entry.cases);
    if (new Set(names).size !== names.length) continue;
    const inventoryEntry = trees.control.get(inventoryPath);
    cuts.push({
      slot, count: names.length, names, entries,
      inventoryDigest: sha256([inventoryEntry?.oid, slot, script, commandDigest]),
      proofDigest: sha256([slot, script, commandDigest, proof]),
    });
  }
  return cuts;
}

/**
 * Names a slot bans: every retired name of the slot, except one that a test file still present in the measured tree
 * reports according to the protected inventory (banning it would fail that surviving case forever).
 */
export function bannedNames(entries: readonly LedgerEntry[], inventory: CaseInventory | undefined, slot: string,
  present: (path: string) => boolean): string[] {
  const surviving = new Set(Object.entries(inventory?.slots[slot]?.files ?? {})
    .filter(([path]) => present(path)).flatMap(([, file]) => file.counted));
  return [...new Set(entries.filter(entry => entry.slot === slot).flatMap(entry => entry.cases))].filter(name => !surviving.has(name));
}

/**
 * Resolve the cuts and the standing bans for one evaluation. The candidate ledger must equal its merge-base ledger with
 * exactly the derived entries appended, so a branch behind the tip is not read as a removal and a credit cannot be
 * claimed twice. Bans come from the target ledger plus the derived entries, whether or not the policy changed.
 */
export function resolveRetirements(trees: RetirementTrees, readBlob: (oid: string) => Buffer,
  slots: readonly { slot: string; script: string }[], isProtected: ProtectedNames): Resolution {
  const units = slots.filter(({ slot }) => v2UnitShard(slot) !== undefined);
  const cuts = derive(trees, readBlob, units, isProtected);
  const derived = cuts.flatMap(cut => cut.entries);
  const origin = readLedger(trees.mergeBase, readBlob);
  const candidate = readLedger(trees.candidate, readBlob);
  if (sha256(candidate) !== sha256([...origin, ...derived])) {
    throw new Error('Retired case ledger must append exactly the derived retirements to the merge-base ledger');
  }
  const target = readLedger(trees.base, readBlob);
  const known = new Set(target.map(entry => sha256(entry)));
  const ledger = [...target, ...derived.filter(entry => !known.has(sha256(entry)))];
  let inventory: CaseInventory | undefined;
  if (ledger.length > 0) inventory = inventorySchema.parse(json(trees.control, inventoryPath, readBlob) ?? { version: 1, slots: {} });
  const bans = new Map<string, string[]>();
  for (const { slot } of units) {
    const names = bannedNames(ledger, inventory, slot, path => occupies(trees.candidate, path));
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

/** The one resolver TA (`inspect`) and Guest-like call, with the active protected policy. */
export function resolvePolicyRetirements(trees: RetirementTrees, readBlob: (oid: string) => Buffer, active: Policy): Resolution {
  const slots = active.roster.flatMap(gate => gate.kind === 'tap' ? [{ slot: gate.slot, script: gate.script }] : []);
  return resolveRetirements(trees, readBlob, slots, protectedNamesOf(active));
}

/** slot-report: the bans of a checkout's own ledger and inventory, with presence read from its working tree. */
export function checkoutBans(root: string, slot: string): string[] | undefined {
  const read = (path: string) => existsSync(join(root, path)) ? JSON.parse(readFileSync(join(root, path), 'utf8')) as unknown : undefined;
  const ledger = read(ledgerPath);
  if (ledger === undefined) return undefined;
  const entries = ledgerSchema.parse(ledger).retired;
  if (entries.length === 0) return undefined;
  const inventory = read(inventoryPath);
  const names = bannedNames(entries, inventory === undefined ? undefined : inventorySchema.parse(inventory), slot,
    path => existsSync(join(root, path)));
  return names.length > 0 ? names : undefined;
}

/** Retirements Git proves for the candidate, without the ledger check (retire-ledger.ts writes the ledger from them). */
export function derivePolicyRetirements(trees: RetirementTrees, readBlob: (oid: string) => Buffer, active: Policy): SlotCut[] {
  const slots = active.roster.flatMap(gate => gate.kind === 'tap' && v2UnitShard(gate.slot) ? [{ slot: gate.slot, script: gate.script }] : []);
  return derive(trees, readBlob, slots, protectedNamesOf(active));
}
