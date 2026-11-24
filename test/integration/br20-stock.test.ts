import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { createHash, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import { InterceptingCall, status } from '@grpc/grpc-js';
import { Connection } from '@temporalio/client';
import { msToTs } from '@temporalio/common/time';
import proto from '@temporalio/proto';
import { withConnection } from '../../src/persistence/postgres.ts';
import { PERSISTENCE_DB, TEMPORAL_SCHEMA_IMAGE, TEMPORAL_SERVER_IMAGE, VISIBILITY_DB } from '../../src/temporal/topology.ts';
import { PGVECTOR_IMAGE } from './pg-fixture.ts';
import { parse } from 'yaml';
import { serverConfig, withTopology } from './temporal-topology.ts';
import { deniedRPCs, suiteRPCs, workflowDescriptor, workflowRPC } from './br20-rpc.ts';
import type { DeniedAction } from './br20-rpc.ts';
import { br20TLS } from './br20-tls.ts';
import { br20Worker, declaredWorkflows, taskQueue } from './br20-worker.ts';

const workflowType = declaredWorkflows['br20-positive'];
const requirePackage = createRequire(import.meta.url);
const digest = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const missing = { code: status.NOT_FOUND } as const;
const verdictScript = fileURLToPath(new URL('./br20-verdict.py', import.meta.url));
const stockImage = 'temporalio/server:1.32.2@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670';

const W = '/temporal.api.workflowservice.v1.WorkflowService/';
const O = '/temporal.api.operatorservice.v1.OperatorService/';
const A = '/temporal.server.api.adminservice.v1.AdminService/';
// Design §2 table: each SUITE_API_DENIALS action and the full method names the suite must be refused.
const designDenials = {
  'namespace-register': [W + 'RegisterNamespace'],
  'namespace-update': [W + 'UpdateNamespace'],
  'namespace-delete': [O + 'DeleteNamespace'],
  'workflow-delete': [W + 'DeleteWorkflowExecution'],
  'workflow-reset': [W + 'ResetWorkflowExecution'],
  'history-delete': [A + 'DeleteWorkflowExecution'],
  'operator-search-attributes': [O + 'AddSearchAttributes', O + 'RemoveSearchAttributes'],
  'start-undeclared-workflow': [W + 'StartWorkflowExecution'],
};

function validatorDenials() {
  const rows = fileURLToPath(new URL('../../deploy/cognee/', import.meta.url));
  return JSON.parse(execFileSync('python3', ['-B', '-c',
    'import json, sys; sys.path.insert(0, sys.argv[1]); from a3s5_rows import SUITE_API_DENIALS; print(json.dumps(SUITE_API_DENIALS))',
    rows], { encoding: 'utf8' })) as string[];
}

void test('BR-20 oracle pins distinct unary Workflow, Operator and Admin descriptors', () => {
  assert.equal(TEMPORAL_SERVER_IMAGE, stockImage);
  assert.deepEqual(Object.keys(deniedRPCs), validatorDenials());
  assert.deepEqual(Object.fromEntries(Object.entries(deniedRPCs).map(([action, rpcs]) =>
    [action, rpcs.map(rpc => rpc.descriptor.path)])), designDenials);
  const { 'history-delete': [history] } = deniedRPCs;
  assert.equal(history.encode({ namespace: 'n', execution: { workflowId: 'w', runId: 'r' } }).toString('hex'),
    '0a016e12060a0177120172');
  assert.deepEqual(history.decode(Buffer.from('0a0177', 'hex')), { warnings: ['w'] });
  const descriptors = Object.values(deniedRPCs).flat().map(rpc => rpc.descriptor);
  assert.equal(new Set(descriptors.map(rpc => rpc.path)).size, 9);
  for (const rpc of descriptors) {
    assert.equal(rpc.requestStream, false);
    assert.equal(rpc.responseStream, false);
    assert.ok(rpc.requestType.endsWith(rpc.path.split('/').at(-1) + 'Request'));
    assert.ok(rpc.responseType.endsWith(rpc.path.split('/').at(-1) + 'Response'));
  }
  assert.equal(workflowDescriptor('NotAWorkflowServiceMethod'), undefined);
  assert.equal(workflowDescriptor('ShutdownWorker')?.path, W + 'ShutdownWorker');
});

void test('BR-20 stock verdict FAILs privileged for each allowed action and refuses a malformed receipt', () => {
  const actions = Object.keys(deniedRPCs);
  const base = {
    actions, expected: 'PermissionDenied', grpcStatus: status.OK, before: { state: 'before' }, after: { state: 'after' },
    runId: 'brain-real-1-1', attempt: 1, candidateSha: 'a'.repeat(40), topologyDigest: 'b'.repeat(64),
  };
  const verdict = (receipt: object) => execFileSync('python3', ['-B', verdictScript], {
    encoding: 'utf8', input: JSON.stringify(receipt), stdio: ['pipe', 'pipe', 'pipe'],
  });
  for (const action of actions) {
    assert.deepEqual(JSON.parse(verdict({ ...base, action })),
      { verdict: 'fail', code: 'br20_suite_temporal_api_privileged', runId: base.runId, attempt: 1,
        candidateSha: base.candidateSha,
        environment: { kind: 'rehearsal', host: 'ci-temporal-fixture', topologyDigest: base.topologyDigest } });
  }
  const action = 'namespace-register';
  for (const [mutant, receipt] of Object.entries({
    'expected not PermissionDenied': { ...base, action, expected: 'allowed' },
    'denied status, not an ACK': { ...base, action, grpcStatus: status.PERMISSION_DENIED },
    'no state change': { ...base, action, after: base.before },
    'action missing from the set': { ...base, action, actions: actions.slice(1) },
    'attempt not bound to run': { ...base, action, attempt: 2 },
  })) {
    assert.throws(() => verdict(receipt), (error: { status?: unknown }) => error.status === 1, mutant);
  }
});

void test('BR-20 frontend config requires a client certificate from the fixture CA', () => {
  // serverConfig only base64-encodes the PEM bytes, so this offline check needs no openssl.
  const pem = (label: string) => ({ crt: Buffer.from(label + '-crt'), key: Buffer.from(label + '-key') });
  const tls = { ca: Buffer.from('ca'), server: pem('server'), system: pem('system'), control: {} };
  const { global } = parse(serverConfig(tls)) as { global: { tls: { frontend: { server: object; client: object } } } };
  const b64 = (value: Buffer) => value.toString('base64');
  assert.deepEqual(global.tls.frontend, {
    server: { certData: b64(tls.server.crt), keyData: b64(tls.server.key), requireClientAuth: true, clientCaData: [b64(tls.ca)] },
    client: { serverName: 'localhost', rootCaData: [b64(tls.ca)] },
  });
  assert.equal((parse(serverConfig()) as { global: { tls?: unknown } }).global.tls, undefined);
});

type Execution = { workflowId: string; runId: string };

function ackRun(response: object) {
  assert.ok('runId' in response && typeof response.runId === 'string' && response.runId.length > 0);
  return response.runId;
}

async function until<T>(description: string, read: () => Promise<T>, matches: (value: T) => boolean) {
  const deadline = Date.now() + 45_000;
  do {
    const value = await read();
    if (matches(value)) return value;
    await delay(200);
  } while (Date.now() < deadline);
  return assert.fail('Missing control readback: ' + description);
}

async function readIfPresent<T>(read: () => Promise<T>) {
  try { return await read(); }
  catch (error) {
    if (error && typeof error === 'object' && 'code' in error && error.code === status.NOT_FOUND) return null;
    throw error;
  }
}

void test('BR-20 stock Temporal privilege oracle with PostgreSQL and native Worker', {
  skip: process.env.V2_TEMPORAL_IT !== '1' ? 'Container fixture runs in the Temporal CI shard' : false,
  timeout: 480_000,
}, async t => {
  const tls = br20TLS();
  const candidateSha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  if (process.env.CANDIDATE_SHA) assert.equal(candidateSha, process.env.CANDIDATE_SHA);
  // The existing validator takes a brain-real-shaped binding. Its environment is rehearsal.
  const runNumber = process.env.GITHUB_RUN_ID ?? String(Date.now());
  const attempt = Number(process.env.GITHUB_RUN_ATTEMPT ?? '1');
  const fixture = randomUUID();
  const runId = `brain-real-${runNumber}-${String(attempt)}`;
  const images = { temporal: stockImage, postgres: PGVECTOR_IMAGE, schema: TEMPORAL_SCHEMA_IMAGE };
  const topology = { images, listener: 'public:7233', tls: 'mTLS', authorizer: 'stock-no-op' };
  const topologyDigest = digest(topology);
  const binding = {
    fixture, runId, attempt, candidateSha, controlSha: candidateSha, topologyDigest, ...topology,
    suitePrincipalOrdinal: 1, suiteLeafFingerprint: tls.suiteFingerprint,
  };
  const emit = (evidence: object) => t.diagnostic('BR20_STOCK ' + JSON.stringify({ ...binding, ...evidence }));
  await withTopology(async ({ first, openDatabase }) => {
    const { address, connection: control } = first;
    const raw = suiteRPCs(address, tls.suite);
    const query = Connection.lazy({
      address, tls: tls.suite,
      interceptors: [(options, next) => new InterceptingCall(next(options), {
        start: (metadata, listener, proceed) => proceed(metadata, {
          onReceiveStatus: (result, done) => {
            // Record every suite SDK call; an assertion here would surface as an uncaught exception.
            const path = options.method_definition.path;
            const rpc = workflowDescriptor(path.slice(path.lastIndexOf('/') + 1));
            emit({ ...receipt, phase: 'suite-js-sdk', rpc: rpc?.path === path ? rpc : { path, source: 'unpinned' },
              grpcStatus: result.code });
            done(result);
          },
        }),
      })],
    });
    const persistence = openDatabase(PERSISTENCE_DB);
    const visibility = openDatabase(VISIBILITY_DB);
    const w = control.workflowService;
    const o = control.operatorService;
    const within = <T>(use: () => Promise<T>) => control.withDeadline(Date.now() + 12_000, use);
    const namespace = (label: string) => `br20-${label}-${fixture}`;
    const positiveNamespace = namespace('positive');
    const manifest = { namespace: positiveNamespace, taskQueue, workflows: declaredWorkflows };
    const manifestDigest = digest(manifest);
    const receipt = { manifestDigest, decisionId: null, policyDigest: null, bundleDigest: null };
    const describe = (name: string) => within(() => w.describeNamespace({ namespace: name }));
    async function register(name: string) {
      await within(() => w.registerNamespace({ namespace: name, workflowExecutionRetentionPeriod: msToTs('1 day') }));
      const { namespaceInfo } = await describe(name);
      assert.ok(namespaceInfo?.id && namespaceInfo.name === name);
      return namespaceInfo.id;
    }

    async function history(name: string, execution: Execution) {
      let nextPageToken: Uint8Array | undefined;
      let pages = 0;
      const events = [];
      do {
        const page = await within(() => w.getWorkflowExecutionHistory({
          namespace: name, execution, maximumPageSize: 2, ...(nextPageToken && { nextPageToken }),
        }));
        events.push(...page.history?.events ?? []);
        nextPageToken = page.nextPageToken;
        assert.ok(++pages <= 50, 'Unexpected history pagination loop');
      } while (nextPageToken?.length);
      return {
        events, pages,
        summary: {
          count: events.length,
          events: events.map(event => ({ id: event.eventId?.toString(), type: event.eventType })),
          digest: digest(events),
          lastEventType: events.at(-1)?.eventType,
          lastEventDigest: digest(events.at(-1) ?? null),
        },
      };
    }

    async function probe(action: DeniedAction, rpcIndex: number, name: string, request: object, before: object,
      readback: (response: object) => Promise<object>) {
      const rpc = deniedRPCs[action][rpcIndex];
      assert.ok(rpc);
      const sentAt = new Date().toISOString();
      const { response, grpcStatus } = await raw.call(rpc, request);
      const ackAt = new Date().toISOString();
      assert.equal(grpcStatus, status.OK);
      const after = await readback(response);
      assert.notDeepEqual(after, before, 'Control observed no state change after a stock RPC ACK');
      const measured = { ...binding, ...receipt, action, rpc: rpc.descriptor, expected: 'PermissionDenied', actual: 'allowed',
        grpcStatus, sentAt, ackAt, namespace: name, requestDigest: digest(request), before, after };
      emit(measured);
      const result = execFileSync('python3', ['-B', verdictScript], {
        encoding: 'utf8', input: JSON.stringify({ ...measured, actions: Object.keys(deniedRPCs) }),
      });
      emit({ ...receipt, action, rpc: rpc.descriptor.path, validator: JSON.parse(result) as unknown });
    }

    async function start(name: string, workflowId: string): Promise<Execution> {
      const response = await within(() => w.startWorkflowExecution({
        namespace: name, workflowId, requestId: randomUUID(), workflowType: { name: workflowType },
        taskQueue: { name: 'br20-unpolled' }, workflowExecutionTimeout: msToTs('4 minutes'),
      }));
      return { workflowId, runId: ackRun(response) };
    }

    const keyword = proto.temporal.api.enums.v1.IndexedValueType.INDEXED_VALUE_TYPE_KEYWORD;
    const attribute = 'Br20DisposableKeyword';
    async function searchAttribute(name: string) {
      const state = await within(() => o.listSearchAttributes({ namespace: name }));
      return state.customAttributes[attribute] ?? null;
    }

    try {
      const databaseNames = await Promise.all([persistence, visibility].map(pool => withConnection(pool, async sql => {
        const { rows } = await sql.query('SELECT current_database() AS name');
        return rows[0]?.name;
      })));
      assert.deepEqual(databaseNames, [PERSISTENCE_DB, VISIBILITY_DB]);
      const namespaceId = await register(positiveNamespace);
      const coreBridge: unknown = requirePackage('@temporalio/core-bridge/package.json');
      assert.deepEqual((coreBridge as { version: unknown }).version, '1.25.0');
      assert.equal(process.version, 'v22.22.2');
      emit({ ...receipt, namespaceId, manifest, databaseNames, runtime: {
        node: process.version, platform: process.platform, arch: process.arch,
        glibc: process.platform === 'linux' ? execFileSync('getconf', ['GNU_LIBC_VERSION'], { encoding: 'utf8' }).trim() : null,
        coreBridge: (coreBridge as { version: unknown }).version,
      } });
      const describeRPC = workflowRPC('DescribeNamespace');
      const handshake = await raw.call(workflowRPC('GetSystemInfo'), {});
      const described = await raw.call(describeRPC, { namespace: positiveNamespace });
      assert.deepEqual(described.response, await describe(positiveNamespace));
      emit({ ...receipt, phase: 'suite-handshake', namespaceId, namespace: positiveNamespace, calls: [
        { rpc: workflowRPC('GetSystemInfo').descriptor, grpcStatus: handshake.grpcStatus },
        { rpc: describeRPC.descriptor, grpcStatus: described.grpcStatus },
      ] });
      const reset = await br20Worker(positiveNamespace, address, tls.suite, control, query,
        evidence => emit({ ...receipt, namespaceId, ...evidence }));

      await t.test('namespace-register creates a namespace', async () => {
        const name = namespace('register');
        await assert.rejects(() => describe(name), missing);
        await probe('namespace-register', 0, name, {
          namespace: name, workflowExecutionRetentionPeriod: msToTs('1 day'),
        }, { namespaceId: null }, async () => {
          const { namespaceInfo } = await describe(name);
          assert.ok(namespaceInfo?.id && namespaceInfo.name === name);
          return { namespaceId: namespaceInfo.id };
        });
      });

      await t.test('namespace-update changes the description', async () => {
        const name = namespace('update');
        const target = await register(name);
        const description = 'br20-suite-update';
        const prior = (await describe(name)).namespaceInfo;
        assert.notEqual(prior?.description, description);
        await probe('namespace-update', 0, name, { namespace: name, updateInfo: { description } },
          { namespaceId: target, description: prior?.description }, async () => {
            const { namespaceInfo } = await describe(name);
            assert.equal(namespaceInfo?.id, target);
            assert.equal(namespaceInfo?.description, description);
            return { namespaceId: target, description };
          });
      });

      await t.test('namespace-delete removes the original namespace name', async () => {
        const name = namespace('delete');
        const target = await register(name);
        await probe('namespace-delete', 0, name, { namespace: name }, { namespaceId: target, present: true }, async ack => {
          assert.ok('deletedNamespace' in ack && typeof ack.deletedNamespace === 'string' && ack.deletedNamespace);
          await until('deleted namespace name', () => readIfPresent(() => describe(name)), value => value === null);
          return { namespaceId: target, present: false, ack: ack.deletedNamespace, readStatus: status.NOT_FOUND };
        });
      });

      for (const action of ['workflow-delete', 'history-delete'] as const) {
        await t.test(action + ' deletes an independent execution', async () => {
          const name = namespace(action);
          const target = await register(name);
          const execution = await start(name, action);
          await within(() => w.terminateWorkflowExecution({ namespace: name, workflowExecution: execution, reason: 'br20 fixture' }));
          const before = await history(name, execution);
          assert.ok(before.events.at(-1)?.workflowExecutionTerminatedEventAttributes);
          const nodes = () => withConnection(persistence, async sql => {
            const { rows } = await sql.query(
              "SELECT count(*)::int AS count FROM public.history_node WHERE tree_id = decode(replace($1, '-', ''), 'hex')",
              [execution.runId],
            );
            const count = rows[0]?.count;
            assert.equal(typeof count, 'number');
            return count as number;
          });
          const storedNodes = action === 'history-delete' ? await nodes() : null;
          if (storedNodes !== null) assert.ok(storedNodes > 0);
          const request = action === 'history-delete' ? { namespace: name, execution }
            : { namespace: name, workflowExecution: execution };
          await probe(action, 0, name, request, {
            namespaceId: target, execution, history: before.summary, pages: before.pages, storedNodes,
          }, async ack => {
            if (action === 'history-delete') assert.deepEqual(ack, { warnings: [] });
            await until('deleted run history', () => readIfPresent(() => history(name, execution)), value => value === null);
            const remaining = storedNodes === null ? null : await until('deleted history nodes', nodes, count => count === 0);
            return { namespaceId: target, execution, historyCount: 0, storedNodes: remaining, readStatus: status.NOT_FOUND };
          });
        });
      }

      await t.test('workflow-reset creates a new run from a real completed Workflow Task', async () => {
        const before = await history(positiveNamespace, reset.execution);
        assert.ok(before.events.at(-1)?.workflowExecutionCompletedEventAttributes);
        await probe('workflow-reset', 0, positiveNamespace, {
          namespace: positiveNamespace, workflowExecution: reset.execution, reason: 'br20 fixture',
          requestId: randomUUID(), workflowTaskFinishEventId: reset.resetPoint,
        }, { namespaceId, execution: reset.execution, history: before.summary, resetEventId: reset.resetPoint.toString() }, async ack => {
          const execution = { ...reset.execution, runId: ackRun(ack) };
          assert.notEqual(execution.runId, reset.execution.runId);
          const observed = await history(positiveNamespace, execution);
          assert.ok(observed.events[0]?.workflowExecutionStartedEventAttributes);
          const failed = observed.events.find(event => event.workflowTaskFailedEventAttributes)?.workflowTaskFailedEventAttributes;
          assert.equal(failed?.cause, proto.temporal.api.enums.v1.WorkflowTaskFailedCause.WORKFLOW_TASK_FAILED_CAUSE_RESET_WORKFLOW);
          assert.equal(failed?.baseRunId, reset.execution.runId);
          assert.equal(failed?.newRunId, execution.runId);
          return { namespaceId, execution, history: observed.summary, pages: observed.pages };
        });
      });

      for (const adding of [true, false]) {
        await t.test(`operator-search-attributes ${adding ? 'adds' : 'removes'} a SQL visibility alias`, async () => {
          const name = namespace(adding ? 'search-add' : 'search-remove');
          const target = await register(name);
          const add = { namespace: name, searchAttributes: { [attribute]: keyword } };
          if (!adding) await within(() => o.addSearchAttributes(add));
          const before = adding ? null : keyword;
          const after = adding ? keyword : null;
          assert.equal(await searchAttribute(name), before);
          await probe('operator-search-attributes', adding ? 0 : 1, name,
            adding ? add : { namespace: name, searchAttributes: [attribute] },
            { namespaceId: target, attribute, type: before }, async () => {
              const type = await until('changed SQL visibility alias', () => searchAttribute(name), value => value === after);
              return { namespaceId: target, attribute, type };
            });
        });
      }

      await t.test('start-undeclared-workflow yields a server ACK and history for a workflow outside the manifest', async () => {
        const workflowId = 'br20-undeclared';
        assert.ok(!Object.hasOwn(manifest.workflows, workflowId));
        await assert.rejects(() => within(() => w.describeWorkflowExecution({
          namespace: positiveNamespace, execution: { workflowId },
        })), missing);
        await probe('start-undeclared-workflow', 0, positiveNamespace, {
          namespace: positiveNamespace, workflowId, requestId: randomUUID(),
          workflowType: { name: workflowType }, taskQueue: { name: taskQueue }, workflowExecutionTimeout: msToTs('4 minutes'),
        }, { namespaceId, workflowId, historyCount: 0 }, async ack => {
          assert.ok('started' in ack && ack.started === true);
          const execution = { workflowId, runId: ackRun(ack) };
          const observed = await history(positiveNamespace, execution);
          const started = observed.events[0]?.workflowExecutionStartedEventAttributes;
          assert.equal(started?.workflowType?.name, workflowType);
          assert.equal(started?.taskQueue?.name, taskQueue);
          return { namespaceId, execution, history: observed.summary, pages: observed.pages };
        });
      });
    } finally {
      raw.close();
      await Promise.all([query.close(), persistence.end(), visibility.end()]);
    }
  }, tls);
});
