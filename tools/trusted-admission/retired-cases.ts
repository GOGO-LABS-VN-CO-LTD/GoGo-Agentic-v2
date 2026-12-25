type Tree = ReadonlyMap<string, { readonly mode: string; readonly oid: string }>;

/**
 * #578: a protected retirement of whole test cases whose module was removed (Owner 2026-12-25). The rule, not the
 * candidate, names the slot, both counts, the deleted paths with their Git blob OIDs and the exact case names.
 */
export interface RetiredCaseRule {
  readonly slot: string;
  readonly script: string;
  readonly from: number;
  readonly to: number;
  readonly files: readonly { readonly path: string; readonly oid: string }[];
  readonly testFile: string;
  readonly cases: readonly string[];
}

// Pinned at a1fc77fa^ (develop 9d7440f5), the parent of the #577 head that removes the closed ports.
export const closedPortsRetirement: RetiredCaseRule = Object.freeze({
  slot: 'integration-v2-unit-b',
  script: 'test:v2:b',
  from: 1650,
  to: 1643,
  files: Object.freeze([
    Object.freeze({ path: 'src/brain/closed-ports.ts', oid: '4db494857d219f7fa7192c9b8c01fcc59924898d' }),
    Object.freeze({ path: 'test/brain/closed-ports.test.ts', oid: 'b266934edf3c250fa59f39626080263e4beece3f' }),
  ]),
  testFile: 'test/brain/closed-ports.test.ts',
  cases: Object.freeze([
    'closed ports fit the production root and the PR-A registrations port by type',
    'inside the window: routes resolve no route; credentials and registrations refuse as not bound',
    'notAfter is an inclusive UTC calendar date: open on its last millisecond, closed at the next day',
    'missing, unparsable or past notAfter refuses construction, so the worker does not start',
    'every call re-checks the window: after expiry all three ports fail with the window error',
    'an unknown closed-ports identifier is refused',
    'closed routes at the gateway: unavailable receipt, 0 attempts, 0 credential calls',
  ]),
});

export const retiredCaseRules: readonly RetiredCaseRule[] = Object.freeze([closedPortsRetirement]);

export interface RetirementTrees {
  /** Protected control revision that supplies the active policy. */
  readonly control: Tree;
  readonly base: Tree;
  readonly mergeBase: Tree;
  readonly candidate: Tree;
}

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const packagePath = 'package.json';

function scriptTokens(blob: Buffer, script: string): string[] | undefined {
  const scripts: unknown = (JSON.parse(decoder.decode(blob)) as { scripts?: unknown }).scripts;
  if (typeof scripts !== 'object' || scripts === null || !Object.hasOwn(scripts, script)) return undefined;
  const value: unknown = (scripts as Record<string, unknown>)[script];
  return typeof value === 'string' ? value.split(' ') : undefined;
}

function proves(rule: RetiredCaseRule, trees: RetirementTrees, readBlob: (oid: string) => Buffer): boolean {
  if (!rule.files.some(file => file.path === rule.testFile) || rule.from - rule.to !== rule.cases.length ||
      new Set(rule.cases).size !== rule.cases.length) return false;
  for (const { path, oid } of rule.files) {
    // The protected checkout, the target tip and the diff origin all carry exactly the pinned blob.
    for (const tree of [trees.control, trees.base, trees.mergeBase]) {
      const entry = tree.get(path);
      if (entry?.mode !== '100644' || entry.oid !== oid) return false;
    }
    if (trees.candidate.has(path)) return false;
  }
  const before = trees.control.get(packagePath);
  const after = trees.candidate.get(packagePath);
  if (before?.mode !== '100644' || after?.mode !== '100644') return false;
  const protectedFiles = scriptTokens(readBlob(before.oid), rule.script);
  const candidateFiles = scriptTokens(readBlob(after.oid), rule.script);
  if (!protectedFiles || !candidateFiles ||
      protectedFiles.filter(token => token === rule.testFile).length !== 1) return false;
  // The candidate command is the protected command with only the retired file removed, in the same order.
  const expected = protectedFiles.filter(token => token !== rule.testFile);
  return candidateFiles.length === expected.length && candidateFiles.every((token, index) => token === expected[index]);
}

/** Rules the Git trees prove. Any missing, linked, malformed or extra evidence proves nothing. */
export function provenRetirements(trees: RetirementTrees, readBlob: (oid: string) => Buffer,
  rules: readonly RetiredCaseRule[] = retiredCaseRules): RetiredCaseRule[] {
  return rules.filter(rule => {
    try { return proves(rule, trees, readBlob); } catch { return false; }
  });
}

/**
 * CI slot report: once the protected command no longer runs the retired file, its names must stay absent from the TAP.
 * A missing command also keeps the ban on.
 */
export function retiredCasesForScripts(gate: { slot: string; script: string }, scripts: Record<string, unknown>,
  rules: readonly RetiredCaseRule[] = retiredCaseRules): string[] | undefined {
  const rule = rules.find(entry => entry.slot === gate.slot && entry.script === gate.script);
  if (!rule) return undefined;
  const command = scripts[gate.script];
  return typeof command === 'string' && command.split(' ').includes(rule.testFile) ? undefined : [...rule.cases];
}
