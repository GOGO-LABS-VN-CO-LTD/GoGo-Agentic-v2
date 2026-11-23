// Preload in the CLI child only. Keep the real runtime checks, authorization, filesystem and exit handling.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { resolve } from 'node:path';
import { mock } from 'node:test';
import * as control from '../../../tools/trusted-admission/control.ts';
import type { Evaluation } from '../../../tools/trusted-admission/contract.ts';
import type { CheckRun } from '../../../tools/trusted-admission/ledger.ts';

const fixture = JSON.parse(process.env.BRAIN_TEST_INPUT ?? '') as { evaluation: Evaluation; runs: CheckRun[]; now: number };
mock.timers.enable({ apis: ['Date'], now: fixture.now });
const { policySha, candidateSha } = fixture.evaluation;
const repo = 'https://api.github.com/repos/example/repository';
globalThis.fetch = (input) => {
  assert.ok(typeof input === 'string');
  const url = new URL(input);
  const resource = url.origin + url.pathname;
  if (resource === repo) return Promise.resolve(Response.json({ id: 819, default_branch: 'develop' }));
  if (resource === repo + '/branches/develop') {
    return Promise.resolve(Response.json({ protected: true, commit: { sha: policySha } }));
  }
  if (resource === repo + '/commits/' + candidateSha + '/pulls') return Promise.resolve(Response.json([]));
  assert.equal(resource, repo + '/commits/' + candidateSha + '/check-runs');
  return Promise.resolve(Response.json({ total_count: fixture.runs.length, check_runs: fixture.runs }));
};
if (candidateSha === policySha) {
  // The protected tip would normally be fetched from GitHub. Its evaluated policy is the test input.
  mock.module(new URL('../../../tools/trusted-admission/control.ts', import.meta.url), {
    namedExports: { ...control, targetEvaluation: (_gh: unknown, candidate: string, revision: string) => {
      assert.equal(candidate, policySha);
      assert.equal(revision, policySha);
      return Promise.resolve({ evaluation: fixture.evaluation });
    } },
  });
}

if (process.env.BRAIN_TEST_PARTIAL_WRITE === '1') {
  const write = fs.writeFileSync;
  fs.writeFileSync = (path, data, options) => {
    if (typeof path === 'string' && path.startsWith(resolve('../brain-authorization')) && typeof data === 'string') {
      write(path, data.slice(0, 16), options);
      throw new Error('injected ENOSPC after 16 receipt bytes');
    }
    write(path, data, options);
  };
  syncBuiltinESMExports();
}
