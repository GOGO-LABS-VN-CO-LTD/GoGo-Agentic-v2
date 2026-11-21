import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { compareSets, gate, gates, issueId, nonblank, parseJson, readJson, taskId, unique } from './inputs.ts';

const tally = z.record(gate, z.number().int().nonnegative());
const exactNonblank = z.string().refine((value) => value.trim().length > 0);
const summary = z.object({
  source_checkboxes: z.number(),
  atomic_assertions: z.number(),
  source_by_gate: tally,
  assertions_by_gate: tally,
});

export const registerSchema = z.object({
  schema_version: z.literal(1),
  plan_version: z.literal('v2'),
  epic_rollup_sha256: z.string().regex(/^[a-f0-9]{64}$/),
  summary: summary.extend({ issues: z.number(), checked_source_checkboxes: z.number() }),
  issues: z.array(z.object({
    issue: issueId,
    task: taskId,
    source: nonblank,
    source_sha256: z.string().regex(/^[a-f0-9]{64}$/),
    depends_on: z.array(taskId),
    summary,
    checkboxes: z.array(z.strictObject({
      issue: issueId,
      locator: nonblank,
      original_text: z.string().min(1),
      source_checked: z.boolean(),
      source_body_line: z.number().int().positive(),
      gate,
      assertions: z.array(z.strictObject({
        id: nonblank,
        assertion: exactNonblank,
        accountable_task: taskId,
        closing_evidence: exactNonblank,
        environment: exactNonblank,
        gate,
        prerequisites: z.array(nonblank),
      })).min(1),
    })),
  })),
});

type Issue = z.infer<typeof registerSchema>['issues'][number];
type Assertion = Issue['checkboxes'][number]['assertions'][number];

const expectedTasks = Array.from({ length: 40 }, (_, index) => taskNumber(index + 1));
const approvedEdgeCount = 173;
const approvedDagDigest = '912abd1ca65b6dcb0455dbc74a4c72bfb80f57ad7bba65df53bf567786a55df8';
const assertionBaselineDigest = '54ae7028d5e9eea5d65159ad26601f85d0f45cc2cdda59243840b50f90e9d325';

const pinnedTextFields = ['accountable_task', 'gate', 'assertion', 'environment', 'closing_evidence'] as const;
export const pinnedAssertionFields = [...pinnedTextFields, 'prerequisites'] as const;

// A core assertion's direct `V2-nnn.core` references are pinned to the approved DAG by the predecessor check and are
// rewritten by refresh-ac when an edge is added, so they stay outside the digest. Every other prerequisite is pinned.
// The set is sorted, so reordering is not a change; dropping, adding or substituting a reference is.
export function pinnedPrerequisites(assertion: Pick<Assertion, 'gate' | 'prerequisites'>): string[] {
  return assertion.prerequisites
    .filter((ref) => assertion.gate !== 'core' || !/^V2-\d{3}\.core$/.test(ref))
    .sort();
}

export function assertionFieldDigests(assertion: Assertion): string[] {
  const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
  return [...pinnedTextFields.map((field) => sha256(assertion[field])), sha256(JSON.stringify(pinnedPrerequisites(assertion)))];
}

function readAssertionBaseline(inputs: string): Map<string, string[]> {
  const bytes = readFileSync(join(inputs, 'ac-evidence-baseline.tsv'));
  if (createHash('sha256').update(bytes).digest('hex') !== assertionBaselineDigest) {
    throw new Error('AC assertion baseline SHA-256 mismatch');
  }
  const requirements = new Map<string, string[]>();
  for (const line of bytes.toString('utf8').slice(0, -1).split('\n')) {
    const [id, ...digests] = line.split('\t');
    if (!id || digests.length !== pinnedAssertionFields.length ||
        !digests.every((digest) => /^[a-f0-9]{64}$/.test(digest)) || requirements.has(id)) {
      throw new Error(`Invalid AC assertion baseline entry: ${line}`);
    }
    requirements.set(id, digests);
  }
  return requirements;
}

function taskNumber(number: number): string {
  return `V2-${String(number).padStart(3, '0')}`;
}

export function approvedDag(path: string): Map<string, string[]> {
  const graph = new Map<string, string[]>();
  for (const line of readFileSync(path, 'utf8').trimEnd().split('\n')) {
    const [number, ...deps] = line.trim().split(/\s+/);
    const task = taskId.parse(`V2-${number}`);
    const predecessors = deps.join(' ') === '—' ? [] : deps.map((dep) => taskId.parse(`V2-${dep}`));
    if (graph.has(task)) throw new Error(`Approved DAG duplicate task: ${task}`);
    unique(predecessors, `Approved DAG ${task}`);
    graph.set(task, predecessors);
  }
  compareSets(graph.keys(), expectedTasks, 'Approved DAG tasks');
  const edgeCount = [...graph.values()].flat().length;
  if (edgeCount !== approvedEdgeCount) {
    throw new Error(`Approved DAG must have ${approvedEdgeCount} edges (found ${edgeCount})`);
  }

  const remaining = new Map(graph);
  while (remaining.size) {
    const ready = [...remaining].filter(([, deps]) => deps.every((dep) => !remaining.has(dep)));
    if (!ready.length) throw new Error('Approved DAG contains a cycle');
    for (const [task] of ready) remaining.delete(task);
  }
  const canonical = [...graph.keys()].sort().map((task) => {
    const predecessors = [...(graph.get(task) ?? [])].sort().map((dep) => dep.slice(3));
    return `${task.slice(3)}<-${predecessors.join(',')}\n`;
  }).join('');
  const digest = createHash('sha256').update(canonical, 'utf8').digest('hex');
  if (digest !== approvedDagDigest) throw new Error(`Approved DAG SHA-256 mismatch (found ${digest})`);
  console.log(`Approved DAG passed. ${graph.size} tasks, ${edgeCount} edges, SHA-256 ${digest}.`);
  return graph;
}

export function sourceCheckboxes(body: string, issue: string) {
  let heading = '(preamble)';
  let ordinal = 0;
  const checkboxes = [];
  for (const [index, line] of body.split(/\r?\n/).entries()) {
    const headingMatch = /^ {0,3}#{1,6}[ \t]+(.+?)\s*$/.exec(line);
    if (headingMatch?.[1]) {
      heading = headingMatch[1];
      ordinal = 0;
    }
    const box = /^[ \t]*(?:[-+*]|\d+[.)])[ \t]+\[([ xX])\](?:[ \t](.*)|$)/.exec(line);
    if (!box) continue;
    const text = box[2] ?? '';
    if (!text.trim()) throw new Error(`${issue} body line ${index + 1}: empty checkbox`);
    ordinal += 1;
    checkboxes.push({
      locator: `${heading} / ${ordinal}`,
      original_text: text,
      source_checked: box[1] !== ' ',
      source_body_line: index + 1,
    });
  }
  unique(checkboxes.map((box) => box.locator), `${issue} source checkbox locators`);
  return checkboxes;
}

function readSnapshot(path: string, issue: number, digest: string): string {
  const bytes = readFileSync(path);
  const { body } = parseJson(bytes.toString('utf8'), path, z.object({
    number: z.literal(issue), body: z.string().min(1),
  }));
  if (createHash('sha256').update(bytes).digest('hex') !== digest) {
    throw new Error(`#${issue}: raw issue snapshot digest disagrees`);
  }
  return body;
}

function checkEpic(path: string, digest: string): void {
  const rollup = sourceCheckboxes(readSnapshot(path, 1, digest), '#1');
  const tasks = rollup.map(({ original_text }) => {
    const match = /^#(\d+) — (V2-\d{3})(?: — .+)?$/.exec(original_text);
    if (!match?.[2] || match[2] !== taskNumber(Number(match[1]) - 1)) {
      throw new Error(`#1: invalid task roll-up checkbox: ${original_text}`);
    }
    return match[2];
  });
  unique(tasks, '#1 roll-up tasks');
  compareSets(tasks, expectedTasks, '#1 roll-up tasks');
}

export function sourceDependencies(body: string, issue: string): string[] {
  const dependencyLines = [...body.matchAll(/^\*\*Depends on:\*\* (.+)$/gm)];
  const dependencyLine = dependencyLines[0]?.[1];
  if (!dependencyLine) throw new Error(`${issue}: missing Depends on line`);
  if (dependencyLines.length > 1) throw new Error(`${issue}: multiple Depends on lines`);
  const dependencies = dependencyLine === 'None' ? [] : dependencyLine.split(', ').map((part) => {
    const match = /^(V2-\d{3}) \(#(\d+)\)$/.exec(part);
    if (!match?.[1] || match[1] !== taskNumber(Number(match[2]) - 1)) {
      throw new Error(`${issue}: malformed Depends on entry ${part}`);
    }
    return match[1];
  });
  unique(dependencies, `${issue} snapshot dependencies`);
  return dependencies;
}

const specialReceipt = /^(?:receipt:[A-Z0-9][A-Z0-9-]*|input:[A-Z][A-Z0-9-]*|milestone:[A-Z][A-Z0-9-]*|authorization:[A-Za-z][A-Za-z0-9-]*)$/;
const checkpointEntry = new Set([
  '#27:Mandatory measurable production qualification (P0) / 1.02',
  '#27:P0 Production qualification DoD / 1.01',
  '#29:Approved Plan v2 release phase split / 1.01',
  '#29:Approved Plan v2 release phase split / 1.02',
  '#29:Approved Plan v2 release phase split / 2.01',
  '#29:Approved Plan v2 release phase split / 2.02',
  '#29:Approved Plan v2 release phase split / 2.03',
  '#30:Approved Plan v2 provider and spending controls / 3.01',
  ...Array.from({ length: 11 }, (_, index) => `#${31 + index}:Evidence required / 3.01`),
]);

function checkPrerequisites(
  assertion: Assertion, task: string, predecessors: string[], evidenceScopes: ReadonlySet<string>,
): void {
  const { id, gate: scope, prerequisites } = assertion;
  unique(prerequisites, `${id} prerequisites`);
  const direct: string[] = [];
  const earlierRecords = new Set<string>();
  for (const ref of prerequisites) {
    const match = /^(receipt:)?(V2-\d{3})\.(core|[MHBS])$/.exec(ref);
    if (!match) {
      if (scope === 'M' && (ref === 'receipt:V2-028.CHECKPOINT' ||
          ref === 'receipt:V2-027.M-and-V2-040.M-and-V2-028-finance-walkthrough')) continue;
      const drill = ref.startsWith('drill:') &&
        ref.slice('drill:'.length).split('/').every((issue) => issueId.safeParse(issue).success);
      if (!drill && !specialReceipt.test(ref)) throw new Error(`${id}: unknown prerequisite ${ref}`);
      continue;
    }
    const producer = taskId.parse(match[2]);
    const evidenceGate = gate.parse(match[3]);
    if (!evidenceScopes.has(`${producer}.${evidenceGate}`)) {
      throw new Error(`${id}: no registered producer for ${ref}`);
    }
    if (!match[1]) {
      if (evidenceGate !== 'core') throw new Error(`${id}: direct task prerequisite must be core: ${ref}`);
      direct.push(producer);
    } else if (evidenceGate !== 'core') {
      if (scope === 'core' || (scope === 'M' && (evidenceGate === 'H' || evidenceGate === 'B'))) {
        throw new Error(`${id}: ${scope} cannot require ${ref}`);
      }
      if (scope === evidenceGate) earlierRecords.add(producer);
    }
  }
  if (scope === 'core') {
    compareSets(direct, predecessors, `${id} core predecessors`);
    if (prerequisites.some((ref) =>
      /^(?:milestone:|authorization:|drill:|receipt:(?:OPUS-|OD7-|40-FULL-|EIGHT-CORE-|FABLE-))/.test(ref))) {
      throw new Error(`${id}: core assertion requires record evidence`);
    }
    return;
  }
  if (!direct.includes(task)) throw new Error(`${id}: record assertion requires ${task}.core`);
  for (const producer of direct) {
    if (producer !== task && !predecessors.includes(producer)) {
      throw new Error(`${id}: ${producer} is not an approved core predecessor`);
    }
  }
  if (earlierRecords.has(task)) throw new Error(`${id}: record evidence refers to its own scope`);

  if (scope === 'M' || scope === 'H' || scope === 'B') {
    const entryEvidence = scope === 'M' && checkpointEntry.has(id);
    const admission = entryEvidence
      ? ['receipt:EIGHT-CORE-GROUPS-AND-CORE-INDEX']
      : ['milestone:CHECKPOINT', 'receipt:OPUS-CLEAN-AND-GREEN-CI'];
    if (!admission.every((ref) => prerequisites.includes(ref)) ||
        (scope === 'M' && !entryEvidence && !prerequisites.includes('authorization:applicable-Mac-window'))) {
      throw new Error(`${id}: incomplete ${scope} admission evidence`);
    }
  }
  if (scope === 'H' || scope === 'B') {
    const window = scope === 'H' ? 'independent-host-infrastructure-and-window' : 'simultaneous-product-topology-and-witness';
    if (!prerequisites.includes(`authorization:${window}`) || !prerequisites.some((ref) => ref.startsWith('drill:'))) {
      throw new Error(`${id}: ${scope} needs an authorized lane and a retiring drill`);
    }
  }
  if (scope === 'S' && !['milestone:PROD-RECORD', 'milestone:MAC-RECORD', 'receipt:40-FULL-DODS-AND-41']
    .every((ref) => prerequisites.includes(ref))) {
    throw new Error(`${id}: production record requires the Mac and release records and all 40 DoDs`);
  }
}

function totals(checkboxes: Issue['checkboxes']) {
  const assertions = checkboxes.flatMap((box) => box.assertions);
  const count = (rows: { gate: string }[]) => ({
    core: rows.filter((row) => row.gate === 'core').length,
    M: rows.filter((row) => row.gate === 'M').length,
    H: rows.filter((row) => row.gate === 'H').length,
    B: rows.filter((row) => row.gate === 'B').length,
    S: rows.filter((row) => row.gate === 'S').length,
  });
  return {
    source_checkboxes: checkboxes.length,
    atomic_assertions: assertions.length,
    source_by_gate: count(checkboxes),
    assertions_by_gate: count(assertions),
  };
}

function checkTotals(label: string, recorded: z.infer<typeof summary>, actual: ReturnType<typeof totals>): void {
  if (recorded.source_checkboxes !== actual.source_checkboxes ||
      recorded.atomic_assertions !== actual.atomic_assertions ||
      gates.some((scope) => recorded.source_by_gate[scope] !== actual.source_by_gate[scope] ||
        recorded.assertions_by_gate[scope] !== actual.assertions_by_gate[scope])) {
    throw new Error(`${label}: checkbox, assertion or gate totals disagree`);
  }
}

export function checkAc(docs: string): void {
  const inputs = join(docs, 'inputs');
  const graph = approvedDag(join(inputs, 'approved-dag.txt'));
  const register = readJson(join(docs, 'ac-register.json'), registerSchema);
  const expectedIssues = expectedTasks.map((_, index) => `#${2 + index}`);
  const issueFiles = readdirSync(join(inputs, 'issues'));
  compareSets(issueFiles, ['1.json', ...expectedIssues.map((issue) => `${issue.slice(1)}.json`)], 'Issue snapshots');
  checkEpic(join(inputs, 'issues/1.json'), register.epic_rollup_sha256);
  const issues = register.issues.map((entry) => entry.issue);
  unique(issues, 'AC register issues');
  compareSets(issues, expectedIssues, 'AC register issues');

  const assertions = register.issues.flatMap((issue) => issue.checkboxes.flatMap((box) => box.assertions));
  const baseline = readAssertionBaseline(inputs);
  for (const assertion of assertions) {
    // Unknown IDs are diagnosed by the parent and ID coverage checks below.
    const expected = baseline.get(assertion.id);
    if (!expected) continue;
    // Prerequisites are compared after the structural prerequisite rules below, which give the specific diagnosis.
    for (const [index, digest] of assertionFieldDigests(assertion).entries()) {
      if (pinnedAssertionFields[index] !== 'prerequisites' && digest !== expected[index]) {
        throw new Error(`${assertion.id}: ${pinnedAssertionFields[index]} disagrees with the baseline`);
      }
    }
  }
  const evidenceScopes = new Set(assertions.map(({ accountable_task, gate }) => `${accountable_task}.${gate}`));
  const markdownRows: string[] = [];
  const ids: string[] = [];
  for (const issue of register.issues) {
    const number = Number(issue.issue.slice(1));
    if (issue.task !== taskNumber(number - 1) || issue.source !== `issues/${number}.json`) {
      throw new Error(`${issue.issue}: incorrect task or source path`);
    }
    const body = readSnapshot(join(inputs, issue.source), number, issue.source_sha256);
    const predecessors = graph.get(issue.task) ?? [];
    unique(issue.depends_on, `${issue.issue} registered dependencies`);
    compareSets(sourceDependencies(body, issue.issue), predecessors, `${issue.issue} snapshot DAG`);
    compareSets(issue.depends_on, predecessors, `${issue.issue} registered DAG`);

    const expected = sourceCheckboxes(body, issue.issue);
    const registered = issue.checkboxes.map((box) => box.locator);
    unique(registered, `${issue.issue} registered checkboxes`);
    compareSets(registered, expected.map((box) => box.locator), `${issue.issue} checkbox coverage`);
    for (const [index, actual] of issue.checkboxes.entries()) {
      const box = expected[index];
      if (!box || actual.issue !== issue.issue || box.locator !== actual.locator ||
          box.original_text !== actual.original_text || box.source_checked !== actual.source_checked ||
          box.source_body_line !== actual.source_body_line) {
        throw new Error(`${issue.issue} ${actual.locator}: checkbox wording, order, parent, status or body line disagrees`);
      }
      unique(actual.assertions.map((assertion) => assertion.assertion), `${issue.issue} ${actual.locator} obligations`);
      const closing = Math.max(...actual.assertions.map((assertion) => gates.indexOf(assertion.gate)));
      if (actual.gate !== gates[closing]) throw new Error(`${issue.issue} ${actual.locator}: incorrect closing gate`);
      for (const assertion of actual.assertions) {
        const prefix = `${issue.issue}:${actual.locator}.`;
        if (!assertion.id.startsWith(prefix) || !/^(?!00)\d{2}$/.test(assertion.id.slice(prefix.length))) {
          throw new Error(`${assertion.id}: invalid assertion ID for parent ${prefix}`);
        }
        ids.push(assertion.id);
        checkPrerequisites(assertion, issue.task, predecessors, evidenceScopes);
      }
    }
    const actual = totals(issue.checkboxes);
    checkTotals(issue.issue, issue.summary, actual);
    markdownRows.push(markdownRow(issue.issue, issue.task, actual));
  }
  unique(ids, 'Atomic assertion IDs');
  const prerequisiteIndex = pinnedAssertionFields.indexOf('prerequisites');
  for (const assertion of assertions) {
    const expected = baseline.get(assertion.id);
    if (expected && assertionFieldDigests(assertion)[prerequisiteIndex] !== expected[prerequisiteIndex]) {
      throw new Error(`${assertion.id}: prerequisites disagrees with the baseline`);
    }
  }
  const inOverlay = (id: string) => /^#(?:3[1-9]|40):/.test(id);
  const expectedIds = [...baseline.keys()];
  const expectedOverlay = expectedIds.filter(inOverlay);
  if (expectedOverlay.length !== 226) throw new Error('A3 assertion baseline must cover 226 atomic IDs');
  if (expectedIds.length !== 1253) throw new Error('AC assertion baseline must cover 1253 atomic IDs');
  compareSets(ids.filter(inOverlay), expectedOverlay, 'A3 atomic assertion IDs');
  compareSets(ids, expectedIds, 'AC atomic assertion IDs');

  const all = register.issues.flatMap((issue) => issue.checkboxes);
  const actual = totals(all);
  checkTotals('AC register', register.summary, actual);
  if (register.summary.issues !== issues.length ||
      register.summary.checked_source_checkboxes !== all.filter((box) => box.source_checked).length) {
    throw new Error('AC register issue or checked-source total disagrees');
  }
  const markdown = readFileSync(join(docs, 'ac-register.md'), 'utf8');
  const rows = markdown.split('\n')
    .filter((line) => /^\|\s*(?:#\d+|\*\*Total\*\*)\s*\|/.test(line))
    .map((line) => line.split('|').slice(1, -1).map((cell) => cell.trim()).join('|'));
  unique(rows, 'AC Markdown totals');
  compareSets(rows, [...markdownRows, markdownRow('**Total**', '', actual)], 'AC Markdown totals');
  const parentTotals = gates.map((scope) => `\`${scope}\` ${actual.source_by_gate[scope]}`).join(', ');
  if (!markdown.split('\n').includes(`Parent closing gates: ${parentTotals}.`)) {
    throw new Error('AC Markdown parent closing-gate totals disagree');
  }
  console.log(`AC register passed. ${issues.length} issues, ${all.length} checkboxes, ${ids.length} assertions.`);
  console.log(`Epic #1 roll-up passed. ${issues.length} task checkboxes.`);
}

function markdownRow(issue: string, task: string, data: ReturnType<typeof totals>): string {
  return [issue, task, data.source_checkboxes, data.atomic_assertions,
    ...gates.map((scope) => data.assertions_by_gate[scope])].join('|');
}
