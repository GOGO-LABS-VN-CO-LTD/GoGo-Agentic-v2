import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { ContextCollector } from '../../src/context/collection.ts';
import type { Collected } from '../../src/context/collection.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { ConnectionBroker, type Sql } from '../../src/persistence/postgres.ts';
import { ReasoningStore } from '../../src/reasoning/store.ts';
import { epoch } from '../contracts/fixtures.ts';
import type { harness } from './reasoning-harness.ts';

// Exercise the real checkpoint writer, authenticated ciphertext and checkpoint reader.
export function checkpointReadback(t: TestContext, h: Awaited<ReturnType<typeof harness>>) {
  const fail = () => assert.fail('unexpected external I/O');
  const broker = new ConnectionBroker({ connect: fail, end: fail }, { head: fail });
  const metadata = new Map<unknown, unknown>();
  const ciphertext = new Map<unknown, unknown>();
  const sql: Sql = { query(statement, args = []) {
    let rows: Record<string, unknown>[] = [{}];
    if (statement.includes('FROM v2.goal_heads')) rows = [{ sequence: 1, revision: 1, scope_epoch: epoch,
      plan_id: null, admission_open: true, workflow_phase: 'reasoning', workflow_sequence: 4 }];
    else if (statement.includes('AS kind,s.token')) rows = [{ kind: 'start_reasoning', phase: 'reasoning' }];
    else if (statement.includes('INSERT INTO v2.reasoning_turns')) metadata.set(args[2], args[5]);
    else if (statement.includes('INSERT INTO v2.reasoning_content')) ciphertext.set(args[2], args[5]);
    else if (statement.includes('SELECT body FROM v2.reasoning_turns')) rows = [{ body: metadata.get(args[2]) }];
    else if (statement.includes('SELECT ciphertext FROM v2.reasoning_content')) rows = [{ ciphertext: ciphertext.get(args[2]) }];
    else if (statement.includes('v2.binding')) rows = [{ allowed: true }];
    else assert.match(statement, /SELECT 1 FROM v2.(reasoning_segments|outbox)/);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  t.mock.method(broker, 'run', (...[, , work]: Parameters<ConnectionBroker['run']>) => work(sql));
  const collector = new ContextCollector(broker, { read: 'reason', export: 'verify' }, fail, fail, { gate: {
    authorizeIn: fail, authorize: fail }, grant: fail });
  const live = { item: h.item };
  const use = collector.use.bind(collector);
  t.mock.method(collector, 'use', (...args: Parameters<ContextCollector['use']>) => {
    const [, , inputs, , signal, consume] = args;
    if (!inputs.length) return use(...args);
    const collected: Collected[] = inputs.map(input => {
      assert.deepEqual(input.ref, live.item.ref);
      return live.item;
    });
    return consume(collected, signal, sql);
  });
  const store = new ReasoningStore(broker, h.store.context, collector,
    new ArtifactEncryption(() => Promise.resolve(Buffer.alloc(32, 1))), 'key', { recordReasoningNotice: fail });
  t.mock.method(h.store, 'checkpoint', (...args: Parameters<ReasoningStore['checkpoint']>) => {
    h.calls.checkpoints.push(args[0]);
    return store.checkpoint(...args);
  });
  Object.assign(h.store, { readCheckpoint: store.readCheckpoint.bind(store) });
  return live;
}
