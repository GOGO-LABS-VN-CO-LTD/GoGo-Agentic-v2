import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Metadata, status as grpcStatus } from '@grpc/grpc-js';
import { Connection } from '@temporalio/client';
import proto from '@temporalio/proto';
import { waitForPilotFrontend } from '../integration/temporal-topology.ts';

const { HealthCheckResponse } = proto.grpc.health.v1;

function rpcError(code: number) {
  return Object.assign(new Error('pilot health fixture'), { code, details: '', metadata: new Metadata() });
}

void test('Pilot readiness waits for WorkflowService even when the aggregate health is SERVING', async t => {
  const connection = Connection.lazy();
  t.after(() => connection.close());
  const responses = [
    rpcError(grpcStatus.UNAVAILABLE),
    rpcError(grpcStatus.DEADLINE_EXCEEDED),
    HealthCheckResponse.create({ status: HealthCheckResponse.ServingStatus.NOT_SERVING }),
    HealthCheckResponse.create({ status: HealthCheckResponse.ServingStatus.SERVING }),
  ];
  const check = t.mock.method(connection.healthService, 'check', (request: { service?: string }) => {
    if (!request.service) return Promise.resolve(HealthCheckResponse.create({ status: HealthCheckResponse.ServingStatus.SERVING }));
    assert.equal(request.service, 'temporal.api.workflowservice.v1.WorkflowService');
    const result = responses.shift();
    assert.ok(result, 'unexpected health probe');
    return result instanceof Error ? Promise.reject(result) : Promise.resolve(result);
  });

  await waitForPilotFrontend(connection, Date.now() + 5_000, t.signal);
  assert.equal(check.mock.callCount(), 4);
});

void test('Pilot readiness preserves permanent errors and honors the startup deadline', async t => {
  const connection = Connection.lazy();
  t.after(() => connection.close());
  const denied = rpcError(grpcStatus.PERMISSION_DENIED);
  const check = t.mock.method(connection.healthService, 'check', () => Promise.reject(denied));

  await assert.rejects(waitForPilotFrontend(connection, Date.now() + 5_000, t.signal), { code: denied.code });
  assert.equal(check.mock.callCount(), 1);
  await assert.rejects(waitForPilotFrontend(connection, Date.now() - 1, t.signal), /report SERVING/u);
  assert.equal(check.mock.callCount(), 1);
});

void test('Pilot readiness stops when the test signal aborts', async t => {
  const connection = Connection.lazy();
  t.after(() => connection.close());
  const controller = new AbortController();
  const reason = new Error('fixture aborted');
  const check = t.mock.method(connection.healthService, 'check', () => {
    controller.abort(reason);
    return Promise.reject(rpcError(grpcStatus.CANCELLED));
  });

  await assert.rejects(waitForPilotFrontend(connection, Date.now() + 5_000, controller.signal), reason);
  assert.equal(check.mock.callCount(), 1);
});
