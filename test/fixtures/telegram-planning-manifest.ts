import { generateKeyPairSync, sign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import type { Product } from '../../src/contracts/scope.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import type { TelegramIntakeRoute } from '../../src/persistence/telegram-intake.ts';
import { launcherTool, modelIdentity } from '../../src/reasoning/routes.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { ToolManifest } from '../../src/contracts/expansion.ts';
import { tool } from '../contracts/fixtures.ts';
import { g5OwnerSpkiDigest } from '../../src/persistence/g5-owner-key.ts';
import { telegramPlanningManifestBytes, telegramPlanningRouteDigest } from '../../src/planning/telegram-planning-manifest.ts';
import type { DirectInputUse, SignedTelegramPlanningManifest, TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';

// Test qualification only: a manifest signed with a per-process test key. Production manifests are Owner inputs.
export function planningTestKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, publicKey, signerKeyId: g5OwnerSpkiDigest(publicKey) };
}

export const planningTestNow = new Date('2026-12-25T00:00:00.000Z');
export const planningWorker = { actorId: 'worker', principalId: 'worker' };

export const planningTestWindow = 'window-1';
export const planningTestBrain = 'planning-brain';

// The registered read-only launcher of a slot for the signed window (test qualification): enable it with this body.
export function planningLauncherManifest(scope: Product, destination: 'openrouter' | 'claude', windowId = planningTestWindow): ToolManifest {
  const pin = launcherTool(destination, windowId);
  return { ...tool, workspace: scope, manifestId: pin.manifestId, manifestVersion: pin.manifestVersion,
    argumentSchemaVersion: pin.argumentSchemaVersion, approvalClass: 'read_only', destination: pin.destination,
    rateScopeId: windowId, budgetScopeId: windowId,
    capability: { ...tool.capability, capabilityId: pin.capabilityId, purpose: pin.purpose, action: 'read',
      exportAllowed: destination === 'openrouter', resource: { kind: 'tool', resourceId: pin.manifestId, scope } } };
}

export function planningLauncherPin(scope: Product, destination: 'openrouter' | 'claude', windowId = planningTestWindow) {
  const manifest = planningLauncherManifest(scope, destination, windowId);
  return { manifestId: manifest.manifestId, manifestVersion: manifest.manifestVersion, manifestHash: canonicalDigest(manifest), destination };
}

export const planningTestDirectInput = { version: 1, authorizationId: 'direct-input-1', requestRevision: 1,
  uses: ['synthesis', 'challenger', 'citation'], destinations: { synthesis: 'openrouter', challenger: 'claude' } } as const satisfies DirectInputUse;

export function planningTestClaims(input: { environmentId: string; scope: Product; route: TelegramIntakeRoute; signerKeyId: string;
  worker?: { actorId: string; principalId: string }; grantor?: { actorId: string; principalId: string }; policyVersion?: string;
  capMicros?: number; privacyReviewId?: string; brainId?: string; directInput?: boolean;
  acceptance?: string[] }): TelegramPlanningClaims {
  const owner = { actorId: 'owner', principalId: 'owner' };
  const acceptance = input.acceptance ?? ['AC-1'];
  return {
    version: 1, kind: 'telegram-planning-manifest', environmentId: input.environmentId, scope: input.scope,
    routeId: input.route.routeId, routeDigest: telegramPlanningRouteDigest(input.route), revision: 1,
    notBefore: '2026-12-01T00:00:00.000Z', notAfter: '2099-12-31T00:00:00.000Z', signerKeyId: input.signerKeyId,
    worker: input.worker ?? planningWorker,
    repositories: [{ repositoryId: 'sandbox', installationId: 'installation-1', repository: input.route.repository,
      baseRef: input.route.baseRef, allowedPaths: ['src', 'test'], riskFloor: 'medium',
      commandIds: ['unit'], checkIds: ['unit-green'], actionIds: [], snapshotPaths: ['src/index.ts', 'test/index.test.ts'] }],
    catalog: {
      commands: [{ commandId: 'unit', argv: ['npm', 'test'] }],
      checks: [{ checkId: 'unit-green', commandId: 'unit', requiredCommands: ['unit'], owner, environmentId: input.environmentId,
        acceptance, dod: { version: 1, dodId: 'unit-green', assertion: 'Unit tests pass', verificationCheckId: 'unit-green',
          evidenceRequired: true } }],
      actions: [],
    },
    requirements: { acceptance, contracts: [] },
    rollback: 'Revert the merge commit.',
    approvalCapabilityId: 'approval-capability-1', grantPolicyRef: 'grant-policy-1',
    publishGrantPolicy: { grantor: input.grantor ?? owner, policyVersion: input.policyVersion ?? 'role-policy-1', maxTtlSeconds: 1800,
      operation: 'plan.publish', resourceKind: 'plan', purpose: 'planning', delegationAllowed: false, exportAllowed: false },
    providerGrantPolicy: { policyVersion: input.policyVersion ?? 'role-policy-1', ttlSeconds: 1800, brainId: input.brainId ?? planningTestBrain,
      launchers: { synthesis: planningLauncherPin(input.scope, 'openrouter'), challenger: planningLauncherPin(input.scope, 'claude') } },
    budget: { windowId: planningTestWindow, billingAccountId: 'account-1', costCenterId: 'cost-center-1', capMicros: input.capMicros ?? 425_984 },
    models: { planner: modelIdentity(productionPlannerRoute), critic: modelIdentity(productionCriticRoute) },
    critique: { profile: 'standard' },
    skillDigests: ['a'.repeat(64)],
    privacyReviewId: input.privacyReviewId ?? 'privacy-review-1',
    // Test qualification only: the Owner key of the harness signs the direct-input authorization.
    ...input.directInput ? { directInputUse: planningTestDirectInput } : {},
  };
}

export function signPlanningManifest(claims: TelegramPlanningClaims, key: KeyObject): SignedTelegramPlanningManifest {
  return { claims, signature: sign(null, telegramPlanningManifestBytes(claims), key).toString('base64url') };
}

// A fake connection's answer to requirePlanningLaunchers' query ($1 scope key, $2 manifest id): the registered,
// enabled launcher for the default window, or what `change` makes of it (undefined = not registered).
export function planningLauncherRows(scope: Product, args: readonly unknown[],
  change: (row: { digest: string; body: ToolManifest; enabled: boolean }) => typeof row | undefined = row => row) {
  const destination = args[1] === 'reasoning-launcher-openrouter' ? 'openrouter' : args[1] === 'reasoning-launcher-claude' ? 'claude' : undefined;
  if (!destination) return [];
  const body = planningLauncherManifest(scope, destination);
  const row = change({ digest: canonicalDigest(body), body, enabled: true });
  return row ? [row] : [];
}

// A synthesis turn's bound context (tgp1b-intake-design.md §1) for tests that dispatch a fixed prompt: the prompt's
// SHA-256 and a stand-in manifest digest.
export const planningTestPrompt = 'Plan this objective';
export function planningTestTurnContext(prompt = planningTestPrompt) {
  return { manifestDigest: sha256(Buffer.from(`manifest:${prompt}`, 'utf8')), promptDigest: sha256(Buffer.from(prompt, 'utf8')) };
}
