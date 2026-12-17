import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';

export async function verifyPilotProofBytes(t: TestContext, argv: string[], fileName: string, runId: string, digest: string) {
  const cwd = await mkdtemp(join(tmpdir(), 'g5-proof-'));
  t.after(() => rm(cwd, { recursive: true, force: true }));
  const file = join(cwd, fileName);
  const [command, ...args] = argv;
  for (const { label, content, valid } of [
    { label: 'wrong run ID', content: 'other-run\n' },
    { label: 'exact bytes', content: runId + '\n', valid: true },
    { label: 'missing LF', content: runId },
    { label: 'CRLF', content: runId + '\r\n' },
    { label: 'extra LF', content: runId + '\n\n' },
    { label: 'extra NUL', content: runId + '\n\0' },
    { label: 'empty file', content: '' },
    { label: 'missing file', content: undefined },
  ]) {
    if (content === undefined) await rm(file);
    else await writeFile(file, content);
    const result = spawnSync(command!, args, { cwd });
    assert.ifError(result.error);
    assert.notEqual(result.status, null);
    t.diagnostic(`G5-proof-file ${label}: exit=${result.status}, planDigest=${digest}`);
    assert.equal(result.status === 0, valid ?? false, label);
  }
}
