import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  ExecutionRequestSchema, ProcessIdentitySchema, stopEvidence, StopResultSchema,
} from '../../src/contracts/execution.ts';
import type { ProcessIdentity, StopObservation } from '../../src/contracts/execution.ts';
import { denyExecutionPolicy, submitExecution } from '../../src/execution/index.ts';
import { executionRequest, operations } from '../execution/fixtures.ts';
import { run } from './fixtures.ts';

const identity: ProcessIdentity = {
  version: 1, path: run, provider: 'codex', slotNonce: '7f9c2b1e-4d3a-4b5c-8e6f-0a1b2c3d4e5f', invocationId: 'invocation-1',
  attemptId: 'attempt-1', sessionId: 'session-1', hostId: 'ci-host', bootId: '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e',
  daemonId: 'daemon-1', containerId: 'c'.repeat(64), imageId: `sha256:${'d'.repeat(64)}`, startedAt: '2026-11-22T00:00:00.000Z',
  pid: 7, pgid: 7, processStart: '123456',
};
const observation: StopObservation = {
  attemptId: identity.attemptId, slotNonce: identity.slotNonce, daemonId: identity.daemonId, containerId: identity.containerId,
  exited: true, removed: true, everStarted: true, exitCode: 0, hostProcesses: 0,
};
const verified = { version: 1, outcome: 'verified_stopped', identity, requestedSignal: 'TERM', signalDelivery: 'confirmed', killed: false, observation,
  evidence: stopEvidence(observation), recordedAt: '2026-11-22T00:00:01.000Z' } as const;

void test('G5 ExecutionRequest and ProcessIdentity are strict and bind run, attempt, lease and session', () => {
  assert.ok(ExecutionRequestSchema.safeParse(executionRequest()).success);
  const { claimRequestId, ...legacy } = executionRequest();
  assert.equal(ExecutionRequestSchema.safeParse(legacy).success, false);
  assert.equal(ExecutionRequestSchema.safeParse({ ...legacy, version: 1 }).success, false);
  assert.equal(ExecutionRequestSchema.safeParse({ ...legacy, version: 1, claimRequestId }).success, false);
  assert.equal(ExecutionRequestSchema.parse(executionRequest()).claimRequestId, claimRequestId);
  assert.ok(ProcessIdentitySchema.safeParse(identity).success);
  assert.equal(ExecutionRequestSchema.safeParse({ ...executionRequest(), argv: ['sh'] }).success, false, 'broker owns argv');
  assert.equal(ExecutionRequestSchema.safeParse({ ...executionRequest(), operation: 'push' }).success, false);
  const withoutEpoch: Record<string, unknown> = { ...executionRequest() };
  delete withoutEpoch.leaseEpoch;
  assert.equal(ExecutionRequestSchema.safeParse(withoutEpoch).success, false);
  assert.equal(ProcessIdentitySchema.safeParse({ ...identity, processStart: 'later' }).success, false);
  assert.equal(ProcessIdentitySchema.safeParse({ ...identity, pid: 0 }).success, false);
});

void test('G5 StopResult: proof outcomes need evidence bound to the same attempt; unconfirmed keeps reason and inventory', () => {
  assert.ok(StopResultSchema.safeParse(verified).success);
  const foreign = { ...observation, attemptId: 'attempt-2' };
  assert.equal(StopResultSchema.safeParse({ ...verified, observation: foreign, evidence: stopEvidence(foreign) }).success, false);
  assert.equal(StopResultSchema.safeParse({ ...verified, evidence: { ...verified.evidence, digest: 'e'.repeat(64) } }).success, false);
  const unremoved = { ...observation, removed: false };
  assert.equal(StopResultSchema.safeParse({ ...verified, observation: unremoved, evidence: stopEvidence(unremoved) }).success, false);
  const otherContainer = { ...observation, containerId: 'f'.repeat(64) };
  assert.equal(StopResultSchema.safeParse({ ...verified, observation: otherContainer, evidence: stopEvidence(otherContainer) }).success, false);
  const remaining = { ...observation, hostProcesses: 1 };
  assert.equal(StopResultSchema.safeParse({ ...verified, observation: remaining, evidence: stopEvidence(remaining) }).success, false,
    'a verified stop needs an empty host process inventory');
  const unobserved = { ...observation, hostProcesses: null };
  assert.equal(StopResultSchema.safeParse({ ...verified, observation: unobserved, evidence: stopEvidence(unobserved) }).success, false);
  assert.equal(StopResultSchema.safeParse({ ...verified, signalDelivery: 'not_requested' }).success, false,
    'a requested signal is never recorded as not requested');
  assert.equal(StopResultSchema.safeParse({ ...verified, requestedSignal: 'none', signalDelivery: 'not_requested' }).success, true);
  const unstarted = { ...observation, containerId: null, exited: false, everStarted: false, exitCode: null, hostProcesses: null };
  const never = { version: 1, outcome: 'never_started', path: run, attemptId: identity.attemptId, slotNonce: identity.slotNonce,
    observation: unstarted, evidence: stopEvidence(unstarted), recordedAt: verified.recordedAt };
  assert.ok(StopResultSchema.safeParse(never).success);
  const started = { ...unstarted, everStarted: true };
  assert.equal(StopResultSchema.safeParse({ ...never, observation: started, evidence: stopEvidence(started) }).success, false);
  const unconfirmed = { version: 1, outcome: 'stop_unconfirmed', path: run, attemptId: identity.attemptId, slotNonce: identity.slotNonce,
    reason: 'removal_unconfirmed', identity, inventory: { containerId: identity.containerId, containerState: 'unknown', processes: [] },
    recordedAt: verified.recordedAt };
  assert.ok(StopResultSchema.safeParse(unconfirmed).success);
  assert.equal(StopResultSchema.safeParse({ ...unconfirmed, reason: undefined }).success, false);
  assert.equal(StopResultSchema.safeParse({ ...unconfirmed, inventory: undefined }).success, false);
});

void test('G5 public entry: production composition denies every operation with policy_unavailable', async () => {
  for (const operation of operations) {
    assert.deepEqual(await submitExecution(executionRequest({ operation })), { status: 'denied', reason: 'policy_unavailable' });
  }
  assert.deepEqual(await submitExecution({ ...executionRequest(), operation: 'push' }), { status: 'rejected', reason: 'invalid_request' });
  assert.deepEqual(await submitExecution(null), { status: 'rejected', reason: 'invalid_request' });
  let ran = false;
  const decision = await denyExecutionPolicy.authorize(executionRequest(), () => { ran = true; return Promise.resolve(1); });
  assert.deepEqual(decision, { admitted: false, reason: 'policy_unavailable' });
  assert.equal(ran, false, 'the deny binding never runs the effect');
});
