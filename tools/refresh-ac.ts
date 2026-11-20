import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import { approvedDag, registerSchema, sourceCheckboxes, sourceDependencies } from './check-ac.ts';
import { compareSets, parseJson, readJson, runCheck, unique } from './inputs.ts';

const a3Issues = new Set([25, 33, 40]);
// Raw #1 snapshot with the sole approved backlog-summary edit for #25, #33 and #40.
const approvedEpicDigest = '6e4ca6421ea3ddc1bbdd022accefd9bd96495c7d6bc2afb4a4d342f03d2d026f';
const sha256 = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');

runCheck(() => {
  const docs = process.argv[2];
  if (!docs) {
    throw new Error('Usage: node --import tsx tools/refresh-ac.ts <staged-docs-directory> [handoff-directory]');
  }
  const handoff = process.argv[3] ?? resolve(import.meta.dirname, '../../dev/handoffs/agentic-v2');
  const mirror = join(handoff, 'issues-v2repo');

  const inputs = join(docs, 'inputs');
  const graph = approvedDag(join(inputs, 'approved-dag.txt'));
  const jsonPath = join(docs, 'ac-register.json');
  const markdownPath = join(docs, 'ac-register.md');
  // Validate the register while preserving its informational fields and serialization order.
  const register = readJson(jsonPath, z.unknown()) as z.input<typeof registerSchema>;
  registerSchema.parse(register);
  const issues = register.issues.map(({ issue }) => issue);
  unique(issues, 'AC register issues');
  compareSets(issues, Array.from({ length: graph.size }, (_, index) => `#${index + 2}`), 'AC register issues');
  const anchors = new Map<string, number>();

  const epicDigest = sha256(readFileSync(join(inputs, 'issues/1.json')));
  if (epicDigest !== approvedEpicDigest) throw new Error('#1: snapshot disagrees with the approved A3 Epic summary');
  register.epic_rollup_sha256 = epicDigest;
  for (const issue of register.issues) {
    const number = Number(issue.issue.slice(1));
    if (issue.source !== `issues/${number}.json`) throw new Error(`${issue.issue}: incorrect source path`);
    const bytes = readFileSync(join(inputs, issue.source));
    const mirrorPath = join(mirror, `${number}.json`);
    const snapshotSchema = z.looseObject({ number: z.literal(number), body: z.string() });
    const snapshot = parseJson(bytes.toString('utf8'), issue.source, snapshotSchema);
    const { body } = snapshot;
    if (a3Issues.has(number)) {
      const approvedBody = readFileSync(join(handoff, 'issue-sync-a3', `${number}.after.md`));
      if (!Buffer.from(body, 'utf8').equals(approvedBody)) {
        throw new Error(`${issue.issue}: snapshot body disagrees with the A3 handoff .after.md`);
      }
      const original = readJson(mirrorPath, snapshotSchema);
      if (!isDeepStrictEqual(snapshot, { ...original, body })) {
        throw new Error(`${issue.issue}: snapshot metadata disagrees with the handoff mirror`);
      }
      issue.source_sha256 = sha256(bytes);
    } else {
      if (!bytes.equals(readFileSync(mirrorPath))) {
        throw new Error(`${issue.issue}: snapshot bytes disagree with the handoff mirror`);
      }
      if (issue.source_sha256 !== sha256(bytes)) {
        throw new Error(`${issue.issue}: original snapshot digest disagrees`);
      }
    }
    const predecessors = graph.get(issue.task) ?? [];
    compareSets(sourceDependencies(body, issue.issue), predecessors, `${issue.issue} snapshot DAG`);
    if (issue.depends_on.some((dep) => !predecessors.includes(dep))) {
      throw new Error(`${issue.issue}: refresh would remove an existing dependency`);
    }

    const boxes = sourceCheckboxes(body, issue.issue);
    compareSets(boxes.map((box) => box.locator), issue.checkboxes.map((box) => box.locator), `${issue.issue} checkbox coverage`);
    const dependenciesChanged = predecessors.length !== issue.depends_on.length;
    for (const [index, registered] of issue.checkboxes.entries()) {
      const box = boxes[index];
      if (!box || box.locator !== registered.locator || box.original_text !== registered.original_text ||
          box.source_checked !== registered.source_checked) {
        throw new Error(`${issue.issue} ${registered.locator}: refresh would change the source checkbox`);
      }
      anchors.set(`${issue.source}:${registered.source_body_line}`, box.source_body_line);
      registered.source_body_line = box.source_body_line;
      for (const assertion of registered.assertions) {
        if (assertion.gate === 'core' && dependenciesChanged) {
          const directCore = /^V2-\d{3}\.core$/;
          const otherEvidence = assertion.prerequisites.filter((ref) => !directCore.test(ref));
          compareSets(assertion.prerequisites.filter((ref) => directCore.test(ref)),
            issue.depends_on.map((dep) => `${dep}.core`), `${assertion.id} previous core predecessors`);
          assertion.prerequisites = [...predecessors.map((dep) => `${dep}.core`), ...otherEvidence];
        }
      }
    }
    if (dependenciesChanged) issue.depends_on = [...predecessors];
  }

  // Keep the register's narrative and assertion rendering while rebinding decoded-body citations.
  const edgeCount = [...graph.values()].flat().length;
  const markdown = readFileSync(markdownPath, 'utf8').replace(/^`(issues\/\d+\.json):(\d+)` \(decoded body\)/gm,
    (_match, source: string, line: string) => {
      const anchor = `${source}:${line}`;
      const currentLine = anchors.get(anchor);
      if (!currentLine) throw new Error(`Unexpected Markdown anchor ${anchor}`);
      anchors.delete(anchor);
      return `\`${source}:${currentLine}\` (decoded body)`;
    }).replace(/^(## Counts\n\n)(?:The \[approved task DAG\].*\n\n)?/m,
    `$1The [approved task DAG](inputs/approved-dag.txt) has ${graph.size} tasks and ${edgeCount} dependency edges.\n\n`);
  if (anchors.size) throw new Error(`Missing Markdown anchors: ${[...anchors.keys()].join(', ')}`);

  writeFileSync(jsonPath, `${JSON.stringify(register, null, 2)}\n`);
  writeFileSync(markdownPath, markdown);
});
