import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';
import type { ResultManifest } from '../../tools/trusted-admission/contract.ts';

void test('#525 slot budget reports QEMU timings from the receipt-bound host gate', t => {
  const bin = mkdtempSync(join(tmpdir(), 'ta-slot-budget-test-'));
  t.after(() => rmSync(bin, { recursive: true, force: true }));
  const planner = 'integration-temporal-pilot-dispatch-planner';
  const recovery = 'integration-postgres-b-recovery';
  const close = 'integration-temporal-pilot-transition-close';
  const digest = 'a'.repeat(64);
  function receipt(runId: number, attempt: number, jobs: [string, number][]): ResultManifest {
    return {
      schemaVersion: 1, nonce: digest, executor: { runId, attempt },
      controllerArtifact: { runId: 99, attempt: 1, artifactId: 6, contentDigest: digest },
      proofs: jobs.map(([slot, jobId]) => ({
        slot, jobId, runId, attempt, gateStep: 5, gateVersion: 1, inputDigest: digest, measuredSha: 'a'.repeat(40),
        executed: true, exitCode: 0, gateConclusion: 'success',
        observation: { kind: 'tap', script: 'test:it', title: 'Fixture', minimum: 1, suiteCount: 1,
          suitePassed: true, tests: 1, directPassed: 1, failed: 0, skipped: 0, todo: 0 },
      })),
    };
  }
  function timing(slot: string, elapsed: number, step = 'Admission host gate') {
    return `Admission / ${slot}\t${step}\t2026-12-20T00:00:00.000Z Admission QEMU: outcome=success qemuElapsedMs=${elapsed} exitStatus=0 signal=null\n`;
  }
  const list = (databaseId: number, attempt: number) => ({ databaseId, attempt });
  const fixtures = {
    runs: [list(103, 1), list(102, 1), list(101, 2)],
    receipts: {
      '103/1': receipt(103, 1, [[planner, 15], [recovery, 16], [close, 17]]),
      '101/2': receipt(101, 2, [[planner, 12]]),
    },
    logs: {
      '103/1/15': timing(planner, 700_000),
      '103/1/16': timing(recovery, 756_000),
      '103/1/17': timing(close, 850_000, 'Upload artifact') + timing(planner, 900_000),
      '101/2/12': timing(planner, 756_001),
    },
  };
  writeFileSync(join(bin, 'gh'), `#!/usr/bin/env node
const assert = require('node:assert/strict');
const { writeFileSync } = require('node:fs');
const { join } = require('node:path');
const fixtures = ${JSON.stringify(fixtures)};
const [run, command, ...args] = process.argv.slice(2);
assert.equal(run, 'run');
switch (command) {
  case 'list':
    assert.deepEqual(args, ['--workflow', 'trusted-admission-executor.yml', '--status', 'completed',
      '--limit', '3', '--json', 'databaseId,attempt']);
    console.log(JSON.stringify(fixtures.runs));
    break;
  case 'download': {
    const [id, nameFlag, name, dirFlag, dir] = args;
    assert.equal(nameFlag, '--name');
    assert.equal(dirFlag, '--dir');
    const match = /^admission-result-(\\d+)$/.exec(name);
    assert.ok(match);
    const receipt = fixtures.receipts[id + '/' + match[1]];
    if (!receipt) process.exit(1);
    writeFileSync(join(dir, 'manifest.json'), JSON.stringify(receipt));
    break;
  }
  case 'view': {
    const [id, attemptFlag, attempt, jobFlag, job, logFlag] = args;
    assert.deepEqual([attemptFlag, jobFlag, logFlag], ['--attempt', '--job', '--log']);
    const log = fixtures.logs[id + '/' + attempt + '/' + job];
    assert.ok(log);
    process.stdout.write(log);
    break;
  }
  default: assert.fail('Unexpected gh command: ' + command);
}
`, { mode: 0o700 });
  const result = spawnSync('npm', ['run', 'ta:slot-budget', '--', '3'], {
    cwd: new URL('../..', import.meta.url), encoding: 'utf8',
    env: { ...process.env, PATH: [bin, process.env.PATH].join(delimiter) },
  });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(result.stdout.includes('Executor runs=3 budget=756000 ms per slot'));
  assert.ok(result.stdout.includes(`${planner} samples=2 p-max=756001 ms run=101 attempt=2 job=12 overBudget=yes`));
  assert.ok(result.stdout.includes(`${recovery} samples=1 p-max=756000 ms run=103 attempt=1 job=16 overBudget=no`));
  assert.ok(result.stdout.includes(`${close} samples=0 p-max=NO DATA`));
  assert.ok(result.stderr.includes(`${close} run=103 attempt=1 job=17 NO DATA`));
  assert.ok(result.stderr.includes('run=102 attempt=1 NO DATA (receipt unavailable)'));
});
