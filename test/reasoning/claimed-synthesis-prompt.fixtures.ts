import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { planningGrantBindings } from '../../src/persistence/telegram-planning-claim.ts';
import { gogo } from '../contracts/fixtures.ts';

// A claim receipt and stored-turn facts for the claimed synthesis preparation over fakes (shapes as in planner-ipc.test.ts).
const attemptId = 'tgp-attempt-' + '1'.repeat(64);
const pins = planningGrantBindings.map((name, index) => ({ binding: name,
  grantId: name === 'publish' ? 'tgp-publish-' + '3'.repeat(64) : 'tgp-grant-' + String(index).repeat(64),
  revision: 1 as const, revokeEpoch: 0 as const, resourceKind: name === 'publish' ? 'plan' as const : 'tool' as const,
  resourceId: name === 'publish' ? 'tgp-plan-' + '2'.repeat(64) : 'reasoning-launcher-openrouter',
  capabilityDigest: String(index).repeat(64), expiresAt: '2026-12-25T00:30:00.000Z' }));
export const receipt = { attemptId, planId: 'tgp-plan-' + '2'.repeat(64), planRevision: 1 as const,
  grant: { grantId: 'tgp-publish-' + '3'.repeat(64), revision: 1 as const, revokeEpoch: 0 as const }, grants: pins,
  grantSetDigest: canonicalDigest(pins), manifestRevision: 1, manifestDigest: 'e'.repeat(64), routeId: 'route-1',
  requestRevision: 1, requestDigest: 'd'.repeat(64), scopeEpoch: 1, membershipEpoch: 1,
  issuedAt: '2026-12-25T00:00:00.000Z', expiresAt: '2026-12-25T00:30:00.000Z' };
const paths = ['src/index.ts', 'test/index.test.ts'];
const files = paths.map((path, index) => {
  const digest = sha256(`file-${index}`);
  return { path, digest, evidence: { scope: gogo, brain: 'product-brain', ref: { evidenceId: `tgp-file-${index}`, revision: 1, digest } } };
});
export const facts = { goalId: 'tg-' + 'a'.repeat(64), createCursor: { lineage: '00000000-0000-4000-8000-000000000001', sequence: 1,
  token: 'c'.repeat(64) }, snapshot: { repositoryId: 'sandbox', commit: 'f'.repeat(40), files: files.map(({ path, digest }) => ({ path, digest })) },
files, input: { scope: gogo, brain: 'telegram-intake', ref: { evidenceId: 'tg-' + 'a'.repeat(64), revision: 1, digest: '9'.repeat(64) } } };
