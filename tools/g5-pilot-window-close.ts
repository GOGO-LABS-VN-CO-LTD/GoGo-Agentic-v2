import { verify } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../src/contracts/digests.ts';
import { g3WindowCloseBytes, SignedG3WindowCloseSchema } from '../src/contracts/g3-window-close.ts';
import { sameScope, sameSubject } from '../src/contracts/scope.ts';
import { permitted, PilotBlocked, pilotPlanningWindow, requirePilot } from '../src/entry/g5-pilot-dispatch-config.ts';
import { workflowKey } from '../src/persistence/commands.ts';
import { g5OwnerSpkiDigest, readG5OwnerKey } from '../src/persistence/g5-owner-key.ts';
import { scopeKey, transaction, withConnection } from '../src/persistence/postgres.ts';
import { opaqueWorkflowId } from '../src/temporal/wire.ts';
import { pilotPlanPath } from './g5-pilot-dispatch.ts';
import type { Host } from './g5-pilot-dispatch.ts';
import type { PilotConfig } from './g5-pilot.ts';

export async function closePilotWindow(config: PilotConfig, host: Host, windowId: string, input: unknown) {
  const proof = SignedG3WindowCloseSchema.safeParse(input).data;
  requirePilot(proof, 'window_close_proof');
  const { claims } = proof;
  const runId = config.dispatch?.runId;
  const rootWindow = pilotPlanningWindow(runId);
  const path = pilotPlanPath(config, claims.runId);
  requirePilot(claims.runId === runId && claims.goalId === path.goalId && claims.windowId === windowId
    && sameScope(claims.scope, config.scope) && claims.environmentId === config.environmentId
    && claims.policyDigest === config.policyDigest && sameSubject(claims.owner, config.identities.owner.subject),
  'window_close_binding');
  requirePilot(process.env.G5_PILOT_WINDOW === undefined || process.env.G5_PILOT_WINDOW === windowId, 'pilot_window_binding');

  const key = await permitted('window_close_owner_key', () =>
    withConnection(host.observer, sql => readG5OwnerKey(sql, config.environmentId)));
  requirePilot(verify(null, g3WindowCloseBytes(claims), key, Buffer.from(proof.signature, 'base64url')), 'window_close_signature');
  const { context } = await host.resolve('owner');
  const provision = host.provision;
  requirePilot(provision, 'window_close_provision');
  const head = await host.journal.head();
  const workflow = workflowKey(config.environmentId, path);
  return permitted('window_close', async () => withConnection(await provision(), client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const { rows: [row] } = await sql.query(
      'SELECT v2.close_g3_window($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS result',
      [claims, canonicalDigest(proof), scopeKey(config.scope), rootWindow, workflow, opaqueWorkflowId(workflow),
        g5OwnerSpkiDigest(key), context.scopeEpoch, sha256(config.identities.owner.externalId), String(head.sequence), head.hash],
    );
    const result = z.union([z.object({ denial: z.string() }),
      z.object({ receipt: z.record(z.string(), z.unknown()) })]).safeParse(row?.result).data;
    requirePilot(result, 'window_close_receipt');
    if ('denial' in result) throw new PilotBlocked(result.denial);
    return result.receipt;
  })));
}
