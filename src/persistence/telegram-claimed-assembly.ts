import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, id } from '../contracts/scope.ts';
import type { GoalPath, Subject } from '../contracts/scope.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../planning/telegram-planning-manifest.ts';
import { lockGoal } from './commands.ts';
import type { ConnectionBroker } from './postgres.ts';
import { scopeKey } from './postgres.ts';
import { requireTelegramPlanningLive } from './telegram-planning-claim.ts';
import type { PlanningClaimRef } from './telegram-planning-claim.ts';
import { readTelegramPlanningManifest } from './telegram-planning-manifest.ts';
import { ClaimedTurnSchema, readClaimedTurnFacts } from './telegram-planning-turns.ts';
import type { ClaimedTurn, ClaimedTurnFacts } from './telegram-planning-turns.ts';

// TGP-P1b I3 (#574, tgp1b-sliceb-design.md §1): the persistence half of claimed assembly. One worker transaction under
// the full live check (shared fence keys, Goal head, attempt fence) reads every durable input the claimed
// PlanningAuthority binds: the fenced Goal head and its Owner, the attempt's pinned manifest, the stored synthesis turn
// and the authoritative facts it was built from. The settlement and recorded author come from the attempt's
// ClaimedPlanningStore (its own definers); the export manifest from the claimed reader. Nothing here decides: the pure
// builder (src/planning/telegram-claimed-authority.ts) refuses any disagreement.
export type ClaimedAssemblyFacts = Readonly<{
  head: { revision: number; planId: string | null };
  owner: Subject;
  manifestDigest: string;
  claims: TelegramPlanningClaims;
  turn: ClaimedTurn;
  facts: ClaimedTurnFacts;
}>;

const Owner = z.object({ owner_actor: id, owner_id: id });

export function readClaimedAssemblyFacts(broker: Pick<ConnectionBroker, 'run'>, worker: TenantContext,
  binding: PlanningClaimsBinding, claim: PlanningClaimRef, goal: GoalPath, signal?: AbortSignal): Promise<ClaimedAssemblyFacts> {
  return broker.run(worker, { purpose: 'reason', action: 'read', recoveryShared: true }, async sql => {
    await requireTelegramPlanningLive(sql, binding, claim, goal);
    const head = await lockGoal(sql, goal, 'metadata');
    const manifest = await readTelegramPlanningManifest(sql, binding);
    const pinned = (await sql.query(`SELECT manifest_digest FROM v2.telegram_planning_attempts
      WHERE scope_id = $1 AND attempt_id = $2 AND plan_id = $3`, [scopeKey(goal.scope), claim.attemptId, claim.planId])).rows[0];
    if (digest.safeParse(pinned?.manifest_digest).data !== manifest.digest) return deny('planning_manifest_changed');
    const stored = (await sql.query(`SELECT body, turn_digest FROM v2.telegram_planning_turns
      WHERE scope_id = $1 AND attempt_id = $2 AND slot = 'synthesis'`, [scopeKey(goal.scope), claim.attemptId])).rows[0];
    if (!stored) return deny('claimed_synthesis_missing');
    const turn = ClaimedTurnSchema.parse(stored.body);
    if (canonicalDigest(turn) !== stored.turn_digest || canonicalDigest(turn.claim) !== canonicalDigest(claim)) {
      return deny('claimed_turn_binding');
    }
    const facts = await readClaimedTurnFacts(sql, worker, claim) ?? deny('snapshot_missing');
    const owner = Owner.safeParse((await sql.query('SELECT owner_actor, owner_id FROM v2.goals WHERE scope_id = $1 AND goal_id = $2',
      [scopeKey(goal.scope), goal.goalId])).rows[0]).data ?? deny('goal_unavailable');
    return { head: { revision: head.revision, planId: head.plan_id }, owner: { actorId: owner.owner_actor, principalId: owner.owner_id },
      manifestDigest: manifest.digest, claims: manifest.claims, turn, facts };
  }, signal);
}
