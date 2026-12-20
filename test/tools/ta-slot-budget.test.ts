import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';
import type { ResultManifest } from '../../tools/trusted-admission/contract.ts';
import { hostGateLayouts } from '../../tools/trusted-admission/control.ts';

void test('#525 slot budget reports receipt-bound host timings even when a sibling slot fails', t => {
  const bin = mkdtempSync(join(tmpdir(), 'ta-slot-budget-test-'));
  t.after(() => rmSync(bin, { recursive: true, force: true }));
  const planner = 'integration-temporal-pilot-dispatch-planner';
  const recovery = 'integration-postgres-b-recovery';
  const close = 'integration-temporal-pilot-transition-close';
  const workflow = 'integration-temporal-workflow';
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
  const partial = { runId: 104, attempt: 2 };
  function job(slot: string, id: number, conclusion: 'success' | 'failure') {
    return {
      id, name: `Admission / ${slot}`, run_id: partial.runId, run_attempt: partial.attempt,
      head_sha: 'a'.repeat(40), check_run_url: `https://api.github.com/repos/gogo/v2/check-runs/${id + 100}`,
      status: 'completed', conclusion,
      steps: hostGateLayouts[1]!.map((name, index, layout) => ({
        name, number: index + 1, status: 'completed', conclusion: index === layout.length - 1 ? conclusion : 'success',
      })),
    };
  }
  const prior = receipt(101, 2, [[planner, 12], [workflow, 13]]);
  const fixtures = {
    runs: [list(104, 2), list(103, 1), list(102, 1), list(101, 2)],
    receipts: {
      '103/admission-result-1': receipt(103, 1, [[planner, 15], [recovery, 16], [close, 17]]),
      '101/admission-result-2': prior,
      [`104/admission-job-2-${planner}`]: {
        executor: partial, requestArtifact: prior.controllerArtifact, nonce: digest, checkRunId: 118,
        slot: planner, measuredSha: 'a'.repeat(40), observation: prior.proofs[0]!.observation,
      },
    },
    jobs: { '104/2': [job(planner, 18, 'success'), job(close, 19, 'failure')], '102/1': [] },
    logs: {
      '104/2/18': timing(planner, 800_000),
      '103/1/15': timing(planner, 700_000),
      '103/1/16': timing(recovery, 756_000),
      '103/1/17': timing(close, 850_000, 'Upload artifact') + timing(planner, 900_000),
      '101/2/12': timing(planner, 700_000),
      '101/2/13': timing(workflow, 756_001),
    },
  };
  writeFileSync(join(bin, 'gh'), String.raw`#!/usr/bin/env node
const assert = require('node:assert/strict');
const { writeFileSync } = require('node:fs');
const { join } = require('node:path');
const fixtures = ${JSON.stringify(fixtures)};
const [run, command, ...args] = process.argv.slice(2);
if (run === 'api') {
  const match = /^repos\/\{owner\}\/\{repo\}\/actions\/runs\/(\d+)\/attempts\/(\d+)\/jobs\?per_page=100$/.exec(command);
  assert.ok(match);
  assert.deepEqual(args, ['--paginate', '--slurp']);
  const jobs = fixtures.jobs[match[1] + '/' + match[2]];
  assert.ok(jobs);
  console.log(JSON.stringify([{ total_count: jobs.length, jobs }]));
  process.exit(0);
}
assert.equal(run, 'run');
switch (command) {
  case 'list':
    assert.deepEqual(args, ['--workflow', 'trusted-admission-executor.yml', '--status', 'completed',
      '--limit', '4', '--json', 'databaseId,attempt']);
    console.log(JSON.stringify(fixtures.runs));
    break;
  case 'download': {
    const [id, nameFlag, name, dirFlag, dir] = args;
    assert.equal(nameFlag, '--name');
    assert.equal(dirFlag, '--dir');
    const receipt = fixtures.receipts[id + '/' + name];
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
  const result = spawnSync('npm', ['run', 'ta:slot-budget', '--', '4'], {
    cwd: new URL('../..', import.meta.url), encoding: 'utf8',
    env: { ...process.env, PATH: [bin, process.env.PATH].join(delimiter) },
  });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(result.stdout.includes('Executor runs=4 budget=756000 ms per slot'));
  assert.match(result.stdout, new RegExp(`${planner} samples=3 p-max=800000 ms run=104 attempt=2 job=18 overBudget=yes`),
    result.stdout);
  assert.ok(result.stdout.includes(`${recovery} samples=1 p-max=756000 ms run=103 attempt=1 job=16 overBudget=no`));
  assert.ok(result.stdout.includes(`${workflow} samples=1 p-max=756001 ms run=101 attempt=2 job=13 overBudget=yes`));
  assert.ok(result.stdout.includes(`${close} samples=0 p-max=NO DATA`));
  assert.ok(result.stderr.includes(`${close} run=103 attempt=1 job=17 NO DATA`));
  assert.doesNotMatch(result.stderr, /run=104 attempt=2/);
  assert.ok(result.stderr.includes('run=102 attempt=1 NO DATA (receipt unavailable)'));
});
