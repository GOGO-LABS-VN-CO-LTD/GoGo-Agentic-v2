import { verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { z } from 'zod';
import { ContextRequirements } from '../context/assessment.ts';
import { canonicalDigest, canonicalize, sha256 } from '../contracts/digests.ts';
import { ApprovedActionSchema, DoDSchema, PlanTaskSchema, RiskSchema } from '../contracts/domain.ts';
import { digest, id, ProductSchema, sameScope, SubjectSchema, text } from '../contracts/scope.ts';
import type { Product } from '../contracts/scope.ts';
import { telegramIntakeRequestRevision, TelegramIntakeRouteSchema } from '../persistence/telegram-intake.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';
import { launcherTool } from '../reasoning/routes.ts';
import type { ReasoningProvider } from '../reasoning/routes.ts';
import { Profile } from './critique-ledger.ts';

// TGP-P1b step 2 §2 (#574): the commissioned planning authority of one production Telegram route. The Owner signs
// the canonical bytes of these claims with the deployment's pinned Ed25519 Owner key; the installer verifies the
// signature against that pin, refuses a revision rollback and pins the digest in the database; the doctor and every
// planning attempt read back the same digest. Every value is an Owner input: repository scope, catalogs, approval
// capability, grant and budget policy, worker identity, models, skills and the privacy review. Nothing here supplies a
// default for any of them.

const ids = z.array(id).max(64);
// The path ceiling a planned task may only narrow: the planner's own path rule, no `.` or `..` segment.
const ceiling = z.string().regex(/^[^/\\\p{Cc}\p{Cf}][^\\\p{Cc}\p{Cf}]*$/u).max(512)
  .refine(path => !path.split('/').some(part => part === '.' || part === '..' || part === ''), 'unsafe_plan_path');
const model = z.strictObject({ provider: z.string().min(1).max(64), model: z.string().min(1).max(128), family: z.string().min(1).max(64) });
export type PlanningModel = z.infer<typeof model>;

const Repository = z.strictObject({
  repositoryId: id, installationId: id,
  repository: TelegramIntakeRouteSchema.shape.repository, baseRef: TelegramIntakeRouteSchema.shape.baseRef,
  allowedPaths: z.array(ceiling).min(1).max(32), riskFloor: RiskSchema,
  commandIds: ids.min(1), checkIds: ids.min(1), actionIds: ids,
  // tgp1b-storage.md §2.1: the exact files (not directories) the snapshot reader may read at the resolved base commit
  // for a claimed planning turn. The Owner signs this read scope; it lies inside the route and manifest path ceilings.
  snapshotPaths: z.array(ceiling).min(1).max(32),
});

// A registered read-only launcher manifest, pinned by exact id, version, registered digest and destination.
const LauncherPin = z.strictObject({ manifestId: id, manifestVersion: id, manifestHash: digest,
  destination: z.enum(['openrouter', 'claude']) });

// tgp1b-intake-design.md §1 (#574): the Owner's versioned authorization for the commissioned worker to disclose the
// canonical Telegram request of its claimed Goal revision to the signed synthesis and challenger destinations, and to
// revalidate that input for publication. Bound to this manifest's route and worker, to the one supported direct
// request revision (which carries zero structured Owner questions) and to the pinned launcher destinations. The
// installer records it as a live row the Owner revokes independently; a manifest without it parks every claimed turn.
export const directInputUses = ['synthesis', 'challenger', 'citation'] as const;
export const DirectInputUseSchema = z.strictObject({
  version: z.literal(1), authorizationId: id,
  requestRevision: z.literal(telegramIntakeRequestRevision),
  uses: z.array(z.enum(directInputUses)).min(1).max(directInputUses.length),
  destinations: z.strictObject({ synthesis: LauncherPin.shape.destination, challenger: LauncherPin.shape.destination }),
});
export type DirectInputUse = z.infer<typeof DirectInputUseSchema>;

export const TelegramPlanningClaimsSchema = z.strictObject({
  version: z.literal(1), kind: z.literal('telegram-planning-manifest'),
  environmentId: id, scope: ProductSchema, routeId: id,
  // The canonical digest of the bound intake route's facts: an edited route is another commission.
  routeDigest: digest,
  revision: z.int().positive().max(Number.MAX_SAFE_INTEGER),
  notBefore: z.iso.datetime(), notAfter: z.iso.datetime(),
  // The SPKI digest of the deployment's pinned Owner key that signed these bytes.
  signerKeyId: digest,
  // The reasoning worker's service membership: it assembles, critiques through its slots and publishes.
  worker: SubjectSchema,
  repositories: z.array(Repository).min(1).max(8),
  catalog: z.strictObject({
    commands: z.array(PlanTaskSchema.shape.commands.element).min(1).max(64),
    checks: z.array(z.strictObject({ checkId: id, dod: DoDSchema, commandId: id, requiredCommands: ids, owner: SubjectSchema,
      environmentId: id, acceptance: ContextRequirements.shape.acceptance })).min(1).max(64),
    actions: z.array(z.strictObject({ actionId: id, binding: ApprovedActionSchema })).max(64),
  }),
  // The Product profile's requirements; every check's acceptance IDs are among them.
  requirements: ContextRequirements,
  rollback: text.max(500),
  approvalCapabilityId: id,
  grantPolicyRef: id,
  // The Owner's standing order for the one `plan.publish` grant PostgreSQL mints at the planning claim (0114). The
  // grantee is `worker`; the TTL is the Owner's, at most the release ceiling.
  publishGrantPolicy: z.strictObject({
    grantor: SubjectSchema, policyVersion: id,
    maxTtlSeconds: z.int().positive().max(3600),
    operation: z.literal('plan.publish'), resourceKind: z.literal('plan'), purpose: z.literal('planning'),
    delegationAllowed: z.literal(false), exportAllowed: z.literal(false),
  }),
  // TGP-P1b 2a (tgp1b-producer.md §2a): the Owner's standing order for the per-attempt provider grants the planning
  // claim mints beside the publish grant: caller grants for effect.preplan_read on both pinned launchers and for
  // evidence.read/export on the signed Brain, and the launchers' business grants. The grantor is
  // publishGrantPolicy.grantor (the Goal Owner); the grantee is `worker`. A manifest without it parks the claim.
  providerGrantPolicy: z.strictObject({
    policyVersion: id, ttlSeconds: z.int().positive().max(3600), brainId: id,
    launchers: z.strictObject({ synthesis: LauncherPin, challenger: LauncherPin }),
  }),
  budget: z.strictObject({ windowId: id, billingAccountId: id, costCenterId: id, capMicros: z.int().positive().max(100_000_000) }),
  models: z.strictObject({ planner: model, critic: model }),
  critique: z.strictObject({ profile: Profile }),
  skillDigests: z.array(digest).min(1).max(16),
  privacyReviewId: id,
  directInputUse: DirectInputUseSchema.optional(),
});
export type TelegramPlanningClaims = z.infer<typeof TelegramPlanningClaimsSchema>;

export const SignedTelegramPlanningManifestSchema = z.strictObject({
  claims: TelegramPlanningClaimsSchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u),
});
export type SignedTelegramPlanningManifest = z.infer<typeof SignedTelegramPlanningManifestSchema>;

// The release ceiling of the publish grant's lifetime; the Owner signs a TTL at or below it.
export const publishGrantTtlCeilingSeconds = 3600;
// The commissioned planning worker's one membership: `command` reads the direct intake origin and writes the Brain
// `none` audit (purpose `command`) and publishes the plan (purpose `planning`); the claimed synthesis starts through
// the generic preplan effect `effect.preplan_read`, which the registry admits only with privilege `dispatch` under
// purpose `reason`. Installer and doctor require all of them; nothing is implied.
// Astra 2a §0: it also reads (`read`, purpose `reason`) and exports (`export`, purpose `verify`) evidence. No
// `execution`, `effect.dispatch`, `plan.decide` or Owner role.
export const planningWorkerPrivileges = ['command', 'dispatch', 'read', 'export'] as const;
export const planningWorkerPurposes = ['command', 'planning', 'reason', 'verify'] as const;
// The slot each pinned launcher serves, and its registered identity for the signed budget window.
export const planningLauncherSlots = { synthesis: 'openrouter', challenger: 'claude' } as const;

export const telegramPlanningManifestCodes = ['planning_manifest_subjects', 'planning_manifest_invalid', 'planning_manifest_signature', 'planning_manifest_binding',
  'planning_manifest_expired', 'planning_manifest_models', 'planning_manifest_catalog', 'planning_manifest_route_scope',
  'planning_manifest_launchers', 'planning_manifest_snapshot_paths', 'planning_manifest_direct_input'] as const;
export type TelegramPlanningManifestCode = (typeof telegramPlanningManifestCodes)[number];
const refuse = (code: TelegramPlanningManifestCode): never => { throw new Error(code); };

export function telegramPlanningManifestBytes(claims: TelegramPlanningClaims) {
  return Buffer.from(canonicalize(claims.version, claims), 'utf8');
}

export function telegramPlanningRouteDigest(route: TelegramIntakeRoute) {
  return canonicalDigest(TelegramIntakeRouteSchema.parse(route));
}

export type PlanningManifestBinding = {
  // The deployment's pinned Owner key and its SPKI digest.
  key: KeyObject; signerKeyId: string;
  environmentId: string; scope: Product; route: TelegramIntakeRoute;
  // The release's fixed planner and critic identities: a manifest naming another model is a later signed revision.
  planner: PlanningModel; critic: PlanningModel; now: Date;
};

const within = (top: string, requested: string) => requested === top || requested.startsWith(top + '/');

function unique(items: readonly string[]) {
  return new Set(items).size === items.length;
}

// Every catalog reference resolves, every ID is unique, and each repository's checks run commands it may run.
function catalogConsistent(claims: TelegramPlanningClaims) {
  const { catalog, repositories, requirements } = claims;
  const commands = new Set(catalog.commands.map(command => command.commandId));
  const checks = new Map(catalog.checks.map(check => [check.checkId, check]));
  const actions = new Set(catalog.actions.map(action => action.actionId));
  const acceptance = new Set(requirements.acceptance);
  if (!unique(catalog.commands.map(item => item.commandId)) || !unique(catalog.checks.map(item => item.checkId))
      || !unique(catalog.actions.map(item => item.actionId)) || !unique(repositories.map(item => item.repositoryId))
      || !unique(repositories.map(item => item.repository)) || !unique(requirements.acceptance)) return false;
  if (!catalog.checks.every(check => check.acceptance.every(item => acceptance.has(item)))) return false;
  return repositories.every(repo => unique(repo.commandIds) && unique(repo.checkIds) && unique(repo.actionIds)
    && repo.commandIds.every(commandId => commands.has(commandId)) && repo.actionIds.every(actionId => actions.has(actionId))
    && repo.checkIds.every(checkId => {
      const check = checks.get(checkId);
      return check !== undefined && check.dod.verificationCheckId === check.checkId && repo.commandIds.includes(check.commandId)
        && check.requiredCommands.every(commandId => repo.commandIds.includes(commandId));
    }));
}

export type PlanningClaimsBinding = Omit<PlanningManifestBinding, 'key' | 'signerKeyId'>;

// The checks that hold at install and again at every read: deployment, Product, route, window, release models,
// catalog and repository scope. The signature is checked only where the pinned Owner key is readable (install).
export function requireTelegramPlanningClaims(claims: TelegramPlanningClaims, binding: PlanningClaimsBinding) {
  if (claims.environmentId !== binding.environmentId || !sameScope(claims.scope, binding.scope)
      || claims.routeId !== binding.route.routeId || !sameScope(binding.route.scope, binding.scope)
      || claims.routeDigest !== telegramPlanningRouteDigest(binding.route)) refuse('planning_manifest_binding');
  const now = binding.now.getTime();
  if (!(Date.parse(claims.notBefore) <= now && now < Date.parse(claims.notAfter))) refuse('planning_manifest_expired');
  if (canonicalDigest(claims.models.planner) !== canonicalDigest(binding.planner)
      || canonicalDigest(claims.models.critic) !== canonicalDigest(binding.critic)
      || claims.models.planner.family === claims.models.critic.family) refuse('planning_manifest_models');
  if (!catalogConsistent(claims)) refuse('planning_manifest_catalog');
  // The bound Telegram route lies inside exactly one commissioned repository: same repository and base, paths within.
  const repos = claims.repositories.filter(repo => repo.repository === binding.route.repository);
  const repo = repos.length === 1 ? repos[0] : undefined;
  if (!repo || repo.baseRef !== binding.route.baseRef
      || !binding.route.allowedPaths.every(requested => repo.allowedPaths.some(top => within(top, requested)))) {
    return refuse('planning_manifest_route_scope');
  }
  // Snapshot files: unique, each inside its repository's ceilings, and for the bound route also inside the route's paths.
  if (!claims.repositories.every(item => unique(item.snapshotPaths)
      && item.snapshotPaths.every(path => item.allowedPaths.some(top => within(top, path))))
      || !repo.snapshotPaths.every(path => binding.route.allowedPaths.some(top => within(top, path)))) {
    refuse('planning_manifest_snapshot_paths');
  }
  // Each pinned launcher is the registered read-only launcher of its slot for the signed budget window.
  for (const [slot, destination] of Object.entries(planningLauncherSlots) as [keyof typeof planningLauncherSlots, ReasoningProvider][]) {
    const pin = claims.providerGrantPolicy.launchers[slot];
    const tool = launcherTool(destination, claims.budget.windowId);
    if (pin.destination !== destination || pin.manifestId !== tool.manifestId || pin.manifestVersion !== tool.manifestVersion) {
      refuse('planning_manifest_launchers');
    }
  }
  // The direct-input authorization names each use once and exactly the pinned launcher destinations.
  const direct = claims.directInputUse;
  if (direct && (!unique(direct.uses) || direct.destinations.synthesis !== claims.providerGrantPolicy.launchers.synthesis.destination
      || direct.destinations.challenger !== claims.providerGrantPolicy.launchers.challenger.destination)) {
    refuse('planning_manifest_direct_input');
  }
  return claims;
}

// Verifies one signed manifest for this deployment, Product, route and release. Returns the claims and the digest
// that the installer pins and every attempt records.
export function verifyTelegramPlanningManifest(input: unknown, binding: PlanningManifestBinding) {
  const parsed = SignedTelegramPlanningManifestSchema.safeParse(input);
  if (!parsed.success) return refuse('planning_manifest_invalid');
  const { claims, signature } = parsed.data;
  const bytes = telegramPlanningManifestBytes(claims);
  if (binding.key.asymmetricKeyType !== 'ed25519' || claims.signerKeyId !== binding.signerKeyId
      || !verify(null, bytes, binding.key, Buffer.from(signature, 'base64url'))) refuse('planning_manifest_signature');
  requireTelegramPlanningClaims(claims, binding);
  return Object.freeze({ claims, digest: sha256(bytes) });
}
export type VerifiedTelegramPlanningManifest = ReturnType<typeof verifyTelegramPlanningManifest>;
