import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { approvedDag, registerSchema, sourceCheckboxes, sourceDependencies } from './check-ac.ts';
import { compareSets, parseJson, readJson, runCheck } from './inputs.ts';

runCheck(() => {
  const docs = process.argv[2];
  if (!docs) throw new Error('Usage: node --import tsx tools/refresh-ac.ts <staged-docs-directory>');

  const inputs = join(docs, 'inputs');
  const graph = approvedDag(join(inputs, 'approved-dag.txt'));
  const jsonPath = join(docs, 'ac-register.json');
  const markdownPath = join(docs, 'ac-register.md');
  // Validate the register while preserving its informational fields and serialization order.
  const register = readJson(jsonPath, z.unknown()) as z.input<typeof registerSchema>;
  registerSchema.parse(register);
  const sha256 = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
  const anchors = new Map<string, number>();

  register.epic_rollup_sha256 = sha256(readFileSync(join(inputs, 'issues/1.json')));
  for (const issue of register.issues) {
    const bytes = readFileSync(join(inputs, issue.source));
    const { body } = parseJson(bytes.toString('utf8'), issue.source, z.object({ body: z.string() }));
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
    issue.source_sha256 = sha256(bytes);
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
