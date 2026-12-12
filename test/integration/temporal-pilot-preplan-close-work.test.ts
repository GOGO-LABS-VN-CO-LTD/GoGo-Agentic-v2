import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { access } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { planBytes, planDigest } from '../../src/contracts/digests.ts';
import { PlanVersionSchema } from '../../src/contracts/domain.ts';
import { pilotPlanPath } from '../../tools/g5-pilot-dispatch.ts';
import { hash, planAuthority } from '../contracts/fixtures.ts';
import { eventually, preplanCase, preplanOptions } from './g5-preplan-close.ts';

void test('#450 pre-plan close refuses durable work and recovery at both steps', preplanOptions, t => preplanCase(t, async fixture => {
  const { query, config } = fixture;
  const types = ['plan', 'reservation', 'publication', 'reasoning', 'planner', 'critic', 'recovery', 'admission', 'cursor', 'snapshot', 'after-cancel'] as const;
  const goals = await fixture.withWorker(async () => {
    const result = [];
    for (const kind of types) result.push({ kind, target: await fixture.create('old-pilot-' + kind, true, {}) });
    return result;
  });
  const { actorId, principalId } = config.identities.worker.subject;
  for (const { kind, target } of goals) {
    const { keys, path } = target;
    const reservation = (goalId: string | null = path.goalId) => query(`INSERT INTO v2.usage_reservations
      (scope_id,goal_id,invocation_id,account_id,body) VALUES ($1,$2,$3,'pilot',$4)`,
    [keys[0], goalId, 'invocation-' + kind, { scope: path.scope, invocationId: 'invocation-' + kind, billingAccountId: 'pilot' }]);
    if (kind === 'snapshot') {
      const initial = await target.head();
      const probe = await fixture.files.file('stale-locked-snapshot.json', JSON.stringify({ mismatchAt: 2 }));
      await assert.rejects(target.launch(undefined, undefined, probe), { code: 1, stderr: /^BLOCKED snapshot_mismatch$/mu });
      assert.deepEqual(await target.head(), initial);
      assert.equal((await target.events()).length, 1);
      assert.deepEqual(await target.issuances(), []);
      continue;
    }
    if (kind === 'after-cancel') {
      const { files } = fixture;
      const reached = join(files.directory, 'finish-ready');
      const release = join(files.directory, 'finish-release');
      const barrier = await files.file('hold-finish.json', JSON.stringify({ reached, release }));
      const result = assert.rejects(target.launch(undefined, barrier), /preplan_close_baseline/u);
      let issuance: unknown;
      try {
        await eventually(t.signal, () => access(reached).then(() => true, () => undefined));
        assert.partialDeepStrictEqual(await target.head(), { sequence: 2, workflow_sequence: 2, workflow_phase: 'cancelling' });
        issuance = await target.assertIssuance();
        await assert.rejects(reservation(), /preplan_goal_closed/u);
        // A write after the orchestration read must still be refused by the resolver's locked read.
        await fixture.seedOpenAdmission(keys);
      } finally { await files.file('finish-release', ''); }
      await result;
      assert.equal((await target.events()).length, 2);
      assert.deepEqual(await target.issuances(), [issuance]);
      continue;
    }
    if (kind === 'plan') {
      const original = planAuthority().plan;
      const planPath = pilotPlanPath(config, 'old-pilot-plan');
      const plan = PlanVersionSchema.parse({ ...original, path: planPath,
        tasks: original.tasks.map(task => ({ ...task, path: { ...planPath, taskId: task.path.taskId } })) });
      await query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, plan.path.planId, plan.revision, planDigest(plan), plan, planBytes(plan)]);
    } else if (kind === 'publication') {
      await query(`INSERT INTO v2.g5_logical_publish_effects VALUES ($1,$2,$3,'task','push',$4,$4)`,
        [...keys, target.workflowId, hash]);
    } else if (kind === 'reasoning') {
      await query("INSERT INTO v2.reasoning_segments (scope_id,goal_id,sequence,status) VALUES ($1,$2,1,'complete')", keys);
    } else if (kind === 'recovery') {
      await query('UPDATE v2.goal_heads SET recovery_readback=$3 WHERE (scope_id,goal_id)=($1,$2)', [...keys, randomUUID()]);
    } else if (kind === 'admission') {
      await fixture.seedOpenAdmission(keys);
    } else if (kind === 'cursor') {
      await query('UPDATE v2.goal_heads SET workflow_token=$3 WHERE (scope_id,goal_id)=($1,$2)', [...keys, 'e'.repeat(64)]);
    } else {
      // Turn foreign keys need a reservation, but only the turn should block this Goal.
      await reservation(kind === 'reservation' ? path.goalId : null);
      if (kind !== 'reservation') {
        const envelope = [...keys, actorId, principalId, hash];
        await query('INSERT INTO v2.pilot_planning_envelopes VALUES ($1,$2,$3,$4,1,$5,$5)', envelope);
        if (kind === 'planner') {
          await query(`INSERT INTO v2.pilot_planner_turns
            (scope_id,goal_id,actor_id,principal_id,revision,envelope_digest,manifest_digest,fence_digest,invocation_id,lease_id,lease_expires_at)
            VALUES ($1,$2,$3,$4,1,$5,$5,$5,'invocation-planner','planner-lease',clock_timestamp()+interval '5 minutes')`, envelope);
        } else {
          await query('INSERT INTO v2.pilot_critique_runs VALUES ($1,$2,$3,$4,1,$5,$5,$5)', envelope);
          await query(`INSERT INTO v2.pilot_critic_turns
            (scope_id,goal_id,actor_id,principal_id,plan_digest,turn_id,slot,request_digest,invocation_id,
              fence_digest,lease_id,started_at,lease_expires_at)
            VALUES ($1,$2,$3,$4,$5,$5,'qa',$5,'invocation-critic',$5,'critic-lease',clock_timestamp(),clock_timestamp()+interval '5 minutes')`, envelope);
        }
      }
    }
    const initial = await target.head();
    const denial = kind === 'cursor' ? 'preplan_close_chain'
      : kind === 'recovery' || kind === 'admission' ? 'preplan_close_baseline' : 'sql_ineligible';
    await assert.rejects(target.launch(), { code: 1, stderr: new RegExp(`^BLOCKED ${denial}$`, 'mu') });
    assert.deepEqual(await target.head(), initial, kind);
    assert.equal((await target.events()).length, 1, kind);
    assert.deepEqual(await target.issuances(), [], kind);
  }
}));
