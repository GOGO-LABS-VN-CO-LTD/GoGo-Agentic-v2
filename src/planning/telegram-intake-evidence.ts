import { z } from 'zod';
import { canonicalize, sha256 } from '../contracts/digests.ts';
import type { Goal } from '../contracts/domain.ts';
import { id, ScopeSchema } from '../contracts/scope.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { GoalArtifact } from '../context/artifacts.ts';
import { telegramIntakeRequestRevision } from '../persistence/telegram-intake.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';

// TGP-P1b (#574): the direct evidence of a Telegram intake request. A Telegram text carries no attachment, yet a plan
// draft cites at least one evidence ref: the Owner's own request, sealed as the Goal's first artifact with its exact
// digest. Planner and critic read it as a direct ref (no Brain retrieval, no Cognee search or credential).
export const telegramIntakeBrain = 'telegram-intake';
// The Owner sent this request revision once: that fact never goes stale. Revocation, tombstones, grants and the
// critique's own freshness are checked separately when a plan is made.
export const telegramIntakeFreshUntil = '9999-12-31T23:59:59.999Z';

// The exact bytes the planner and critic see: the Owner's objective and the route's commissioned scope. The route ID
// stays in this provenance; the source revision is the request revision.
export function telegramIntakeEvidenceBytes(goal: Pick<Goal, 'path' | 'objective' | 'createdAt'>, route: TelegramIntakeRoute) {
  return Buffer.from(canonicalize(1, {
    goalId: goal.path.goalId, requestRevision: telegramIntakeRequestRevision, objective: goal.objective,
    createdAt: goal.createdAt, routeId: route.routeId, repository: route.repository, baseRef: route.baseRef,
    allowedPaths: route.allowedPaths,
  }));
}

export function telegramIntakeSourceRevision(goalId: string) {
  return id.parse(`${goalId}:${telegramIntakeRequestRevision}`);
}

// Every field derives from the stored Goal and the bound route, so a replay of the create builds the same artifact
// and the same manifest digest.
export function telegramIntakeArtifact(goal: Pick<Goal, 'path' | 'objective' | 'createdAt' | 'owner'>, route: TelegramIntakeRoute,
  keyId: string): Omit<GoalArtifact, 'path'> {
  const bytes = telegramIntakeEvidenceBytes(goal, route);
  const evidenceDigest = sha256(bytes);
  const evidenceId = id.parse(goal.path.goalId);
  const scope = goal.path.scope;
  const evidence = { scope, brain: telegramIntakeBrain, ref: { evidenceId, revision: 1, digest: evidenceDigest } };
  // `input`: the Owner's own words, not a repository source.
  const origin = { kind: 'input', locator: evidenceId, sourceRevision: telegramIntakeSourceRevision(evidenceId) } as const;
  const source = { version: 1, scope, brainId: telegramIntakeBrain, sourceId: evidenceId, sourceRevision: origin.sourceRevision,
    aclRevision: 1, collectorPrincipalId: goal.owner.principalId, observedAt: goal.createdAt, digest: evidenceDigest } as const;
  return { evidence, origin, keyId: id.parse(keyId), bytes, documents: [{ revision: 1, document: {
    version: 1, scope, brainId: telegramIntakeBrain, documentId: evidenceId, source, digest: evidenceDigest,
    classification: 'private', freshUntil: telegramIntakeFreshUntil,
  } }] };
}

// Commissioned once per Product (Owner-approved): the exact memberships that read the intake text, each with its
// purpose and whether it exports (planner and critic send the text to their model; the critique verifier is the DB
// principal that calls readEvidence). QA verifier, reader and poll operator are never listed in P1b.
export const TelegramIntakeReaderSchema = z.strictObject({
  scope: ScopeSchema, principalId: id, actorId: id, purpose: id, export: z.boolean(),
});
export type TelegramIntakeReader = z.infer<typeof TelegramIntakeReaderSchema>;
export const TelegramIntakeReadersSchema = z.array(TelegramIntakeReaderSchema).min(1).max(16).superRefine((readers, issue) => {
  // One ACL row per (grantee scope, principal) and revision: a second entry for the same principal is ambiguous.
  const keys = readers.map(reader => `${scopeKey(reader.scope)}\n${reader.principalId}`);
  if (new Set(keys).size !== keys.length) issue.addIssue({ code: 'custom', message: 'telegram_intake_readers_duplicate' });
});
