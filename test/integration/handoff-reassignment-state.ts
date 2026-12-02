import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { STATE_QUERY } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { handoffCommandState } from './handoff-bind.ts';
import { assertPolicyDenial } from './pg-fixture.ts';
import { fields } from './temporal-fixture.ts';
import type { TemporalTopology } from './temporal-topology.ts';
import { workerEntryCase } from './worker-entry.ts';

export async function handoffReassignmentStateCase(t: TestContext, topology: TemporalTopology, pool: ConnectionPool) {
  for (const mode of ['state', 'missing-grant'] as const) {
    await t.test(mode === 'state' ? 'Owner moves A to B through GoalIngress' : 'B is a member without the task grant', st =>
      workerEntryCase(st, topology, pool, mode, async (sub, inputs, grantRecipient) => {
        const { admin, path, ingress, owner, recipients, handle, checkpoint, answer, restart, eventually } = inputs;
        const a = canonicalDigest(recipients.a.principal.subject);
        const b = canonicalDigest(recipients.b.principal.subject);
        const snapshot = () => handle.query<Snapshot>(STATE_QUERY);
        const readDb = () => handoffCommandState(admin, path);
        const current = await eventually('A handoff projected in PostgreSQL and Temporal', async () => {
          const { wait, cursor } = await snapshot();
          const db = await readDb();
          if (!wait || cursor.sequence !== db.head.workflow_sequence || cursor.sequence !== db.head.revision) return null;
          assert.deepEqual(db.head.workflow_wait, wait);
          assert.equal(wait.kind, 'handoff');
          assert.equal(wait.digest, canonicalDigest(checkpoint));
          assert.equal(wait.recipientDigest, a);
          return { db, wait };
        });
        const { epoch } = current.wait;
        const command = { ...fields(path, 'reassign-from-state', current.db.head.revision), kind: 'goal_control',
          control: { kind: 'reassign_handoff', wait: checkpoint, epoch, recipientDigest: b } } as const;
        if (!grantRecipient) {
          await assert.rejects(ingress.submit(owner, command), { message: 'invalid_handoff_reassignment' });
          assert.deepEqual(await readDb(), current.db);
          assert.equal(current.db.counts.reassignments, 0);
          assert.deepEqual((await snapshot()).wait, current.wait);
          sub.diagnostic(JSON.stringify({ checkpoint, epoch, recipient: a, counts: current.db.counts }));
          return;
        }

        const { runId } = await handle.describe();
        const reassigned = await ingress.submit(owner, command).catch((error: unknown) => {
          sub.diagnostic(JSON.stringify({ checkpoint, epoch, recipientA: a, recipientB: b, revision: command.expectedRevision,
            outcome: error instanceof Error ? error.message : String(error) }));
          throw error;
        });
        assert.equal(reassigned.delivery, 'sent');
        assert.deepEqual((await ingress.submit(owner, command)).event, reassigned.event);
        const moved = await eventually('B handoff projected in PostgreSQL and Temporal', async () => {
          const { wait, cursor } = await snapshot();
          const db = await readDb();
          if (cursor.sequence !== reassigned.event.sequence || db.head.workflow_sequence !== cursor.sequence) return null;
          assert.deepEqual(wait, { ...current.wait, recipientDigest: b, epoch: epoch + 1 });
          assert.deepEqual(db.head.workflow_wait, wait);
          assert.deepEqual(db.counts, { ...current.db.counts, reassignments: 1 });
          return db;
        });

        await restart();
        assert.equal((await handle.describe()).runId, runId);
        assert.deepEqual((await snapshot()).wait, moved.head.workflow_wait);
        const control = { kind: 'answer', wait: checkpoint, epoch: epoch + 1, answer } as const;
        await assertPolicyDenial(admin, ingress.submit(recipients.a, {
          ...fields(path, 'old-recipient-answer', moved.head.revision), kind: 'goal_control', control,
        }), 'stale_handoff_recipient');
        assert.deepEqual(await readDb(), moved);
        assert.deepEqual((await snapshot()).wait, moved.head.workflow_wait);

        const response = { ...fields(path, 'new-recipient-answer', moved.head.revision), kind: 'goal_control', control } as const;
        const accepted = await ingress.submit(recipients.b, response);
        assert.equal(accepted.delivery, 'sent');
        await eventually('B answer consumed the wait in PostgreSQL and Temporal', async () => {
          const { wait, cursor } = await snapshot();
          const db = await readDb();
          if (cursor.sequence < accepted.event.sequence || db.head.workflow_sequence < accepted.event.sequence) return null;
          assert.equal(wait, null);
          assert.equal(db.head.workflow_wait, null);
          return db;
        });
        assert.deepEqual((await ingress.submit(recipients.b, response)).event, accepted.event);
        const after = await readDb();
        assert.equal(after.counts.answers, 1);
        assert.equal(after.counts.reassignments, 1);
        assert.equal(after.counts.dispatches, moved.counts.dispatches);
        assert.equal(after.counts.settlements, moved.counts.settlements);
        sub.diagnostic(JSON.stringify({ workflowId: handle.workflowId, runId, checkpoint,
          recipientA: a, recipientB: b, deadlineMs: current.wait.deadlineMs, epochBefore: epoch, epochAfter: epoch + 1,
          reassignEventId: reassigned.event.eventId, answerEventId: accepted.event.eventId, counts: after.counts }));
      }));
  }
}
