import { isAbsolute, resolve } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import type { CliReceipt } from '../contracts/cli.ts';
import { id } from '../contracts/scope.ts';
import { openRouterTurn } from '../reasoning/api-turn.ts';
import type { ApiTurn, ApiTurnOptions } from '../reasoning/api-turn.ts';
import { CLI_ROUTES, defaultSelection, modelIdentity, pinnedCritic, RouteSelection } from '../reasoning/routes.ts';
import { readHostCredential } from './g5-host-files.ts';

// TGP-P1b (#574): the provider side of production planning for the Telegram profile (Owner 2026-12-25). Tasks run by
// weight: the planner (synthesis) is the lightest and runs on OpenRouter with the code-default synthesis route, which
// reports the served model; full plan critique stays on the pinned Claude CLI route (subscription) in the existing
// critic slot. The planner key file is owned by the planner service UID; the worker only ever calls its port. No
// provider is called until the privacy prompt/data review and the provider DPA have a recorded review ID.
// Owner selection of the model per role is a later config step: the routes here are code defaults.

const absolute = z.string().refine(path => isAbsolute(path) && resolve(path) === path && path !== '/');
const cap = z.int().positive().max(100_000_000);

export const PlannerRoute = RouteSelection.refine(
  (route): route is Extract<RouteSelection, { provider: 'openrouter' }> => route.provider === 'openrouter' && route.family === 'gpt',
  'planner_route');
export type PlannerRoute = Extract<RouteSelection, { provider: 'openrouter' }>;

// Code defaults. The planner is the OpenRouter synthesis route; the critic is the single pinned Claude CLI route the
// existing critique slot accepts (`claude_result`). Independence is a family property: planner `gpt`, critic `claude`.
export const productionPlannerRoute: PlannerRoute = PlannerRoute.parse(defaultSelection('synthesis'));
export const productionCriticRoute = pinnedCritic([modelIdentity(CLI_ROUTES.challenger)])!;

export const ProductionPlanningProvidersSchema = z.strictObject({
  planner: z.strictObject({ keyFile: absolute, capMicros: cap }),
  // The receipt verifier and reconciler's own credentials on the billing account (tgp1b-3c-review Q3), held by the
  // verifier UID: a management key for the Analytics lookup, a separate inference key used only for generation readback
  // (a management key is refused there), and the hash of the commissioned planner key the lookup is filtered to.
  verifier: z.strictObject({ managementKeyFile: absolute, readKeyFile: absolute, plannerKeyHash: z.string().regex(/^[A-Za-z0-9_-]{8,128}$/u) })
    .optional(),
  // Absent until the review is recorded: the doctor keeps the service down and no port is built.
  privacyReviewId: id.optional(),
});
export type ProductionPlanningProviders = z.infer<typeof ProductionPlanningProvidersSchema>;

export const productionPlanningProviderCodes = ['telegram_production_planning_providers',
  'telegram_production_provider_review_required', 'telegram_production_provider_custody'] as const;

// The doctor's check: providers commissioned, families independent, review recorded. Reads no key.
export function requireProductionPlanningProviders(input: unknown): ProductionPlanningProviders & { privacyReviewId: string } {
  const parsed = ProductionPlanningProvidersSchema.safeParse(input);
  if (!parsed.success) throw new Error('telegram_production_planning_providers');
  const { privacyReviewId } = parsed.data;
  if (!privacyReviewId) throw new Error('telegram_production_provider_review_required');
  return { ...parsed.data, privacyReviewId };
}

export const plannerRefusals = ['planner_failed', 'planner_model_mismatch', 'planner_usage_missing', 'planner_over_cap'] as const;
export type PlannerResult =
  | { ok: true; receipt: CliReceipt; proposal: unknown; billedMicros: number }
  | { ok: false; code: (typeof plannerRefusals)[number]; receipt: CliReceipt; rejectedRequestId?: string };
export type PlannerTurn = (prompt: string, signal: AbortSignal, options?: ApiTurnOptions) => Promise<PlannerResult>;

// The OpenRouter turn already refuses another served model and a cost above the route's reserve. The production
// planner also needs the exact pinned identity, reported token usage, a reported cost and the purpose's own cap.
export function verifiedPlannerTurn(api: ApiTurn, route: PlannerRoute, capMicros: number): PlannerTurn {
  const pinned = PlannerRoute.parse(route);
  const identity = canonicalDigest(modelIdentity(pinned));
  return async (prompt, signal, options) => {
    const { receipt, proposal, billedUsd, rejectedRequestId } = await api('synthesis', prompt, signal, pinned, options);
    if (rejectedRequestId !== undefined) return { ok: false, code: 'planner_failed', receipt, rejectedRequestId };
    if (!receipt.served || canonicalDigest(modelIdentity(receipt.served)) !== identity || receipt.servedSource !== 'provider_reported') {
      return { ok: false, code: receipt.failure?.openRouter?.stage === 'model_mismatch' || receipt.served ? 'planner_model_mismatch'
        : 'planner_failed', receipt };
    }
    const raw = receipt.raw;
    if (raw.source !== 'provider' || raw.usage.input_tokens === undefined || raw.usage.output_tokens === undefined
        || billedUsd === undefined) {
      return { ok: false, code: 'planner_usage_missing', receipt };
    }
    const billedMicros = Math.ceil(billedUsd * 1_000_000);
    if (billedMicros > capMicros || receipt.failure?.openRouter?.stage === 'over_reserve') {
      return { ok: false, code: 'planner_over_cap', receipt };
    }
    if (receipt.failure || proposal === undefined) return { ok: false, code: 'planner_failed', receipt };
    return { ok: true, receipt, proposal, billedMicros };
  };
}

async function readProviderKey(path: string, forbidden: readonly string[]) {
  const bytes = await readHostCredential(path, forbidden, 'telegram_production_provider_custody')
    .catch(() => { throw new Error('telegram_production_provider_custody'); });
  try {
    const key = bytes.toString('utf8').trim();
    if (!/^[A-Za-z0-9_-]+$/u.test(key)) throw new Error('telegram_production_provider_custody');
    return key;
  } finally { bytes.fill(0); }
}

// Built inside the verifier's process, under its own UID. Absent verifier credentials keep the reconciler down.
export async function openPlannerVerifierCredentials(input: unknown, forbidden: readonly string[]) {
  const { verifier } = requireProductionPlanningProviders(input);
  if (!verifier) throw new Error('telegram_production_verifier_credentials');
  return { managementKey: await readProviderKey(verifier.managementKeyFile, forbidden),
    readKey: await readProviderKey(verifier.readKeyFile, forbidden), plannerKeyHash: verifier.plannerKeyHash };
}

// Built inside the planner purpose's service process, under its own UID: the key file must belong to that UID (0600
// in a 0700 directory). The critic holds no key here: it is the subscription Claude CLI behind the critic slot.
export async function openPlannerProvider(input: unknown, forbidden: readonly string[],
  fetcher?: Parameters<typeof openRouterTurn>[1]): Promise<PlannerTurn> {
  const { keyFile, capMicros } = requireProductionPlanningProviders(input).planner;
  return verifiedPlannerTurn(openRouterTurn(await readProviderKey(keyFile, forbidden), fetcher), productionPlannerRoute, capMicros);
}
