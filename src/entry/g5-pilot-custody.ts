import { constants } from 'node:fs';
import { open, realpath } from 'node:fs/promises';
import { isAbsolute, relative } from 'node:path';
import { z } from 'zod';
import { PlanVersionSchema, ReplanDecisionSchema } from '../contracts/domain.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { GrantSchema } from '../contracts/expansion.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import { ReplanCompletionSchema, ReplanEvidenceSchema } from '../contracts/replan.ts';
import { digest, EvidenceRefSchema, id, PlanPathSchema, revision, samePlan, SubjectSchema, timestamp } from '../contracts/scope.ts';
import { CompletionReadback } from '../persistence/replan.ts';
import { TelegramIntakeRouteSchema } from '../persistence/telegram-intake.ts';

import { requirePilot } from './g5-pilot-dispatch-config.ts';
import type { PilotCustodyHost } from './g5-pilot-dispatch-config.ts';

export const pilotTelegramRoute = TelegramAddressSchema.omit({ userId: true }).extend({
  ownerUserId: TelegramAddressSchema.shape.userId,
});

export const PilotCustodyPlanSchema = z.strictObject({
  environmentId: id, policyDigest: digest, path: PlanPathSchema, planDigest: digest,
  telegram: pilotTelegramRoute.extend({ createdAt: timestamp, grantExpiresAt: timestamp }).optional(),
  // #269: the Owner-approved intake route (no Goal, review or grant).
  telegramIntake: TelegramIntakeRouteSchema.omit({ routeId: true, scope: true }).optional(),
  memberships: z.array(z.strictObject({
    name: z.enum(['owner', 'worker']), role: z.enum(['owner', 'service']), subject: SubjectSchema,
    epoch: revision, purposes: z.array(id), privileges: z.array(id),
  })),
  grants: z.record(z.string(), GrantSchema.refine(grant => grant.kind === 'direct')),
  baseReviewer: z.strictObject({ subject: SubjectSchema, publicKey: z.string().max(512) }).optional(),
  replans: z.array(z.strictObject({
    decision: ReplanDecisionSchema,
    evidence: ReplanEvidenceSchema.array().min(1),
    candidate: PlanVersionSchema.optional(),
    completions: z.array(z.strictObject({ proof: ReplanCompletionSchema, receipt: EvidenceRefSchema, readback: CompletionReadback })).max(128).optional(),
    baseReviewSignature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u).optional(),
  })).max(8).optional(),
});

export async function readPilotCustodyPlan(host: Omit<PilotCustodyHost, 'repository'>, reason: string) {
  const file = process.env.G5_APPROVED_CUSTODY_PLAN;
  requirePilot(file && isAbsolute(file) && await realpath(file) === file && inside(host.tenantRoot, file)
    && !inside(host.worktreeRoot, file), reason);
  const { planDigest: checksum, ...proposal } = PilotCustodyPlanSchema.parse(JSON.parse((await privateBytes(file)).toString('utf8')));
  requirePilot(checksum === process.env.G5_APPROVED_CUSTODY_DIGEST && checksum === canonicalDigest(proposal)
    && proposal.environmentId === host.environmentId && proposal.policyDigest === host.policyDigest
    && samePlan(proposal.path, host.plan), reason);
  return proposal;
}

export async function privateBytes(path: string, requireSingleLink = true) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    requirePilot(stat.isFile() && stat.uid === process.getuid?.() && (!requireSingleLink || stat.nlink === 1)
      && [0o400, 0o600].includes(stat.mode & 0o7777) && stat.size <= 256 * 1024, 'dispatch_file_custody');
    return file.readFile();
  } finally { await file.close(); }
}

export function inside(root: string, path: string) {
  const delta = relative(root, path);
  return delta === '' || (!isAbsolute(delta) && delta !== '..' && !delta.startsWith('../'));
}
