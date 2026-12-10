import type { ChildProcess } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { Client, Connection } from '@temporalio/client';
import pg from 'pg';

type Identity = {
  sha: string; goalId: string; workflowId: string; runId: string;
  requestId: string; attemptId: string; invocationId: string; temporalRunId: string | undefined;
};

class G5LostAckWaitError extends Error {
  constructor(step: string, identity: Identity) {
    super(`step=${step} workflowId=${identity.workflowId} runId=${identity.temporalRunId ?? identity.runId}`);
    this.name = 'G5LostAckWaitError';
  }
}

export function watchLostAck(t: TestContext, identity: Identity, options: {
  dsn: string; scopeId: string; address: string; namespace: string;
}) {
  const abort = new AbortController();
  const signal = AbortSignal.any([t.signal, abort.signal]);
  const children = new Set<Promise<unknown>>();
  const trace = (step: string, state: string, metadata?: unknown) =>
    t.diagnostic(JSON.stringify({ ...identity, at: new Date().toISOString(), step, state, metadata }));

  async function postgres(signal: AbortSignal) {
    const db = new pg.Client({ connectionString: options.dsn, application_name: 'g5-lost-ack-diagnostic',
      connectionTimeoutMillis: 2_500, statement_timeout: 2_500, query_timeout: 2_500 });
    let closing: Promise<void> | undefined;
    const close = () => closing ??= db.end();
    const stop = () => { void close().catch(() => undefined); };
    signal.addEventListener('abort', stop, { once: true });
    try {
      await db.connect();
      const { rows } = await db.query(`WITH activity AS (
        SELECT pid, application_name, state, wait_event_type, wait_event,
          round(extract(epoch FROM clock_timestamp() - xact_start)::numeric, 3) AS transaction_age_s,
          pg_blocking_pids(pid) AS blockers
        FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
      ), relevant AS (
        SELECT * FROM activity WHERE state<>'idle' OR application_name LIKE 'g5-lost-ack:%'
          OR pid IN (SELECT unnest(blockers) FROM activity)
      )
      SELECT
        (SELECT json_agg(relevant ORDER BY pid) FROM relevant) AS activity,
        (SELECT json_agg(json_build_object('pid', l.pid, 'type', l.locktype, 'mode', l.mode,
          'granted', l.granted, 'relation', c.relname) ORDER BY l.pid, l.granted)
          FROM pg_locks l LEFT JOIN pg_class c ON c.oid=l.relation WHERE l.pid IN (SELECT pid FROM relevant)) AS locks,
        (SELECT row_to_json(h) FROM (SELECT sequence, workflow_sequence, workflow_phase, workflow_terminal_pending
          FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)) h) AS goal,
        (SELECT json_agg(o) FROM (SELECT sequence, workflow_control->>'kind' AS kind FROM v2.outbox
          WHERE (scope_id,goal_id)=($1,$2) ORDER BY sequence DESC LIMIT 8) o) AS outbox,
        (SELECT json_agg(s) FROM (SELECT sequence, phase FROM v2.workflow_steps
          WHERE (scope_id,goal_id)=($1,$2) ORDER BY sequence DESC LIMIT 8) s) AS projection`,
      [options.scopeId, identity.goalId]);
      return rows[0] as unknown;
    } finally {
      signal.removeEventListener('abort', stop);
      await close();
    }
  }

  async function temporal(signal: AbortSignal) {
    const connection = Connection.lazy({ address: options.address, connectTimeout: '2 seconds' });
    try {
      return await connection.withAbortSignal(signal, () => connection.withDeadline(Date.now() + 2_500, async () => {
        const client = new Client({ connection, namespace: options.namespace });
        const current = await client.workflow.getHandle(identity.workflowId, identity.temporalRunId).describe();
        const history = await client.workflow.getHandle(identity.workflowId, current.runId).fetchHistory();
        const pending = current.raw.pendingWorkflowTask;
        return { temporalRunId: current.runId, status: current.status.name, taskQueue: current.taskQueue,
          pendingWorkflowTask: pending && { state: pending.state, attempt: pending.attempt },
          activities: current.raw.pendingActivities?.map(activity =>
            ({ id: activity.activityId, type: activity.activityType?.name, state: activity.state, attempt: activity.attempt })),
          events: history.events?.flatMap(event => {
            const kinds = Object.keys(event).filter(key => /^(workflowTask|activityTask|workflowExecutionCompleted).*EventAttributes$/u.test(key)
              && event[key as keyof typeof event] != null);
            return kinds.length ? [{ id: String(event.eventId), kinds,
              activityType: event.activityTaskScheduledEventAttributes?.activityType?.name }] : [];
          }).slice(-14) };
      }));
    } finally { await connection.close(); }
  }

  async function snapshot(step: string) {
    const deadline = AbortSignal.timeout(3_000);
    await Promise.all(Object.entries({ postgres: postgres(deadline), temporal: temporal(deadline) }).map(async ([source, read]) => {
      try {
        const result = await Promise.race([read, delay(3_000, 'snapshot_timeout', { ref: false })]);
        trace(step, 'snapshot.' + source, result);
      } catch (error) {
        trace(step, 'snapshot.' + source, { error: error instanceof Error ? error.name : 'unknown' });
      }
    }));
  }

  async function drain(step: string, release?: Promise<unknown>) {
    const timer = new AbortController();
    try {
      await Promise.race([Promise.all([release, ...children]), delay(3_000, undefined, { signal: timer.signal }).then(() => {
        throw new G5LostAckWaitError(step, identity);
      })]);
    } finally { timer.abort(); }
  }

  return {
    signal, snapshot, trace,
    async run<T>(step: string, work: () => Promise<T>): Promise<T> {
      signal.throwIfAborted();
      const timer = new AbortController();
      let timeout: G5LostAckWaitError | undefined;
      trace(step, 'start');
      try {
        return await Promise.race([work(), delay(30_000, undefined, { signal: timer.signal }).then(() => {
          timeout = new G5LostAckWaitError(step, identity);
          throw timeout;
        })]);
      } catch (error) {
        if (timeout && error === timeout) await snapshot(step);
        throw error;
      } finally {
        timer.abort();
        trace(step, 'end');
      }
    },
    track(child: ChildProcess) {
      const closed = new Promise(resolve => child.once('close', resolve));
      children.add(closed);
      void closed.then(() => children.delete(closed));
    },
    drain,
    async close(release: () => Promise<unknown>) {
      trace('teardown', 'start');
      abort.abort();
      try {
        await drain('teardown', release());
      } finally {
        trace('teardown', 'end');
      }
    },
  };
}
