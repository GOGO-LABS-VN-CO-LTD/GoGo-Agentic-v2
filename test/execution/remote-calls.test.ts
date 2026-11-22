import assert from 'node:assert/strict';
import { test } from 'node:test';
import { submitExecution } from '../../src/execution/index.ts';
import { executionRequest, operations } from './fixtures.ts';
import { countRemoteCalls } from './remote-calls.ts';

void test('G5S1-F-09 public entry makes zero remote calls and its counter detects a real HTTP attempt', async () => {
  assert.equal(await countRemoteCalls(async () => {
    for (const operation of operations) await submitExecution(executionRequest({ operation }));
  }), 0);
  assert.equal(await countRemoteCalls(async () => {
    // Count the attempt even when the local endpoint refuses the connection.
    await fetch('http://127.0.0.1:65534/g5-control', { signal: AbortSignal.timeout(1000) }).catch(() => {});
  }), 1);
});
