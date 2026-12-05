import { constants } from 'node:fs';
import { open, realpath } from 'node:fs/promises';
import { isAbsolute, relative } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { GrantSchema } from '../contracts/expansion.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import { digest, id, PlanPathSchema, revision, samePlan, SubjectSchema, timestamp } from '../contracts/scope.ts';
import { requirePilot } from './g5-pilot-dispatch-config.ts';
import type { PilotCustodyHost } from './g5-pilot-dispatch-config.ts';

export const pilotTelegramRoute = TelegramAddressSchema.omit({ userId: true }).extend({
  ownerUserId: TelegramAddressSchema.shape.userId,
});

const custodyPlan = z.strictObject({
  environmentId: id, policyDigest: digest, path: PlanPathSchema, planDigest: digest,
  telegram: pilotTelegramRoute.extend({ createdAt: timestamp, grantExpiresAt: timestamp }).optional(),
  memberships: z.array(z.strictObject({
    name: z.enum(['owner', 'worker']), role: z.enum(['owner', 'service']), subject: SubjectSchema,
    epoch: revision, purposes: z.array(id), privileges: z.array(id),
  })),
  grants: z.record(z.string(), GrantSchema.refine(grant => grant.kind === 'direct')),
});

export async function readPilotCustodyPlan(host: Omit<PilotCustodyHost, 'repository'>, reason: string) {
  const file = process.env.G5_APPROVED_CUSTODY_PLAN;
  requirePilot(file && isAbsolute(file) && await realpath(file) === file && inside(host.tenantRoot, file)
    && !inside(host.worktreeRoot, file), reason);
  const { planDigest: checksum, ...proposal } = custodyPlan.parse(JSON.parse((await privateBytes(file)).toString('utf8')));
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
