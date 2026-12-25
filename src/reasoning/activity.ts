import type { Turn } from '../temporal/workflows/protocol.ts';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { authorizeClarification, contextUnknowns } from '../context/assessment.ts';
import type { ContextRequirements, DecisionNeed } from '../context/assessment.ts';
import { EvidenceFailure, provenanceManifest } from '../context/collection.ts';
import type { Collected } from '../context/collection.ts';
import { launchFailure, providerVerifiedModel } from '../contracts/cli.ts';
import type { LaunchFailure } from '../contracts/cli.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { deny, sameScope } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath, Subject } from '../contracts/scope.ts';
import { Effects, requireEffectsPolicy } from '../persistence/effects.ts';
import type { EffectsPolicy, ResolveEffect } from '../persistence/effects.ts';
import type { ResolvePlanDigests } from '../persistence/commands.ts';
import { withTimeout } from '../persistence/postgres.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import type { RunReasoning } from '../temporal/activities.ts';
import { LauncherError, PreStartLauncherError } from '../launcher/docker.ts';
import type { DockerLauncher, PreparedLaunch } from '../launcher/docker.ts';
import { makeSnapshot } from '../launcher/snapshot.ts';
import type { ProviderSlots } from '../launcher/slots.ts';
import type { Provider } from '../launcher/pins.ts';
import type { ApiTurn } from './api-turn.ts';
import { NO_BRAIN, requireBrainEvidence } from '../brain/activity.ts';
import type { BrainGate } from '../brain/activity.ts';
import { EMPTY_SCRATCH, evaluate, GRAPH_VERSION, loadGraph } from './graph.ts';
import type { Outcome } from './graph.ts';
import { CritiqueReply } from '../planning/critique.ts';
import type { CritiqueAuthority, CritiqueDispatch, CritiqueRequest, PlanCritic } from '../planning/critique.ts';
import type { PlanCandidate } from '../planning/candidates.ts';
import { requireCritiqueTurn } from './critique-dispatch.ts';
import { hasTerminalReceipt, lost, readCli, settlement } from './receipt.ts';
import { buildCritiquePrompt, buildReasoningPrompt, precedingForPrompt } from './prompt.ts';
import type { OwnerTask } from './prompt.ts';
import { launcherTool, LAUNCH_MS, MAX_PROMPT_BYTES } from './routes.ts';
import type { ReasoningProvider, Role } from './routes.ts';
import { baseTurn, boundInvocation, LaunchArguments, nextScratch, turnRoute } from './store.ts';
import type { TelegramPlanningAttempts } from '../persistence/telegram-planning-claim.ts';
import type { Observation, ReasoningStore, TurnRequest } from './store.ts';

const Notice = z.enum(['provider_busy','v1_reserved','budget_exhausted','provider_unavailable','provider_quarantined',
  'reconciliation_required','context_recovery_required','independent_family_unverified','independent_served_family_unverified']);
type Notice = z.infer<typeof Notice>;
type Config = {
  store: ReasoningStore; broker: ConnectionBroker; resolveEffect: ResolveEffect; resolvePlanDigests: ResolvePlanDigests; slots: ProviderSlots; launcher: DockerLauncher; root: string; window: string;
  effectPolicy: EffectsPolicy;
  apiTurn?: ApiTurn;
  // Trusted Brain composition (createBrainTurns), or NO_BRAIN as an explicit opt-out.
  // Every turn re-proves its frozen Brain refs under its own participant before
  // assembly, reservation or launch. Omitting the field is a type error.
  brain: BrainGate;
  critique?: {
    critic: PlanCritic;
    resolve(path: GoalPath, requestDigest: string, signal: AbortSignal): Promise<{
      candidate: PlanCandidate; authority: CritiqueAuthority;
    } | null>;
  };
  requirements(path: GoalPath): Promise<ContextRequirements>;
  decision?: (path: GoalPath, questionId: string, signal: AbortSignal) => Promise<DecisionNeed | undefined>;
  // TGP-P1b: the claimed production Telegram attempt (0114). `verify` rechecks it before a claimed synthesis may start
  // without a checkpoint; `fence` rechecks it inside every provider-start transaction on that transaction's connection.
  // `grantOf` resolves the turn's caller grant by (attempt, binding) for the registry proof (tgp1b-producer.md §2a).
  planning?: Pick<TelegramPlanningAttempts, 'verify' | 'fence' | 'grantOf'>;
  recipient(path: GoalPath, role: Role): Subject;
  // A trusted operator adapter ensures the shared V1 credential slot and measured host reserve.
  v1Permit(provider: Provider): Promise<(() => void) | null>;
  // Durable notices name the route's own provider: codex, claude or openrouter.
  notify(event: { path: GoalPath; provider: ReasoningProvider; code: Notice; attempt: string; eventId: string; failure?: LaunchFailure | null }): Promise<void>;
};

const startupReconciliations = new WeakMap<DockerLauncher, ReturnType<DockerLauncher['reconcile']>>();

function reconcileStartup(launcher: DockerLauncher, slots: ProviderSlots) {
  const pending = startupReconciliations.get(launcher);
  if (pending) return pending;
  const started = launcher.reconcile(record => slots.read(record.provider)?.nonce !== record.slotNonce);
  startupReconciliations.set(launcher, started);
  return started;
}

// A claimed production turn runs on the launcher registered for its signed window (the claim checked that pin); every
// other turn keeps the historical window-free identity.
export function expectedLauncher(provider: ReasoningProvider, args: Pick<LaunchArguments, 'planningClaim'>, window: string) {
  return launcherTool(provider, args.planningClaim ? window : undefined);
}

// Pass this adapter to Effects for the dedicated read-only tool. #43 invokes
// it again in its start transaction, after asynchronous launch preparation.
export function authorizeReasoningEvidence(store: ReasoningStore, resolve: ResolveEffect, turn: TurnRequest,
  window: string, manifestDigest: string, nonce: string, parent: AbortSignal, candidateRef?: EvidenceRef, claim?: Turn,
  planning?: Config['planning']): ResolveEffect {
  return async (context, intent, input, state, readout) => {
    if (context !== store.context) return deny('wrong_reasoning_context');
    const args = LaunchArguments.parse(input);
    if (args.grantEpoch !== state.scopeEpoch) return deny('stale_reasoning_grant_epoch');
    const { provider } = turnRoute(turn);
    const expected = expectedLauncher(provider, args, window);
    const { capability, tool } = intent.approvedAction;
    const registered = readout.manifest;
    if (!tool || !registered || registered.approvalClass !== 'read_only' || canonicalDigest(registered) !== tool.manifestHash
        || tool.manifestId !== expected.manifestId || tool.manifestVersion !== expected.manifestVersion
        || tool.argumentSchemaVersion !== expected.argumentSchemaVersion || tool.destination !== expected.destination
        || capability.capabilityId !== expected.capabilityId || capability.action !== 'read'
        || capability.purpose !== expected.purpose || capability.exportAllowed !== (provider === 'openrouter')
        || capability.resource.kind !== 'tool' || capability.resource.resourceId !== expected.manifestId
        || !sameScope(capability.resource.scope, intent.path.scope)
        || canonicalDigest(intent) !== canonicalDigest(turn.intent) || canonicalDigest(args) !== canonicalDigest(turn.args)) {
      return deny('reasoning_launcher_binding_mismatch');
    }
    const signal = AbortSignal.any([AbortSignal.timeout(4_500), parent]);
    if (args.previous) await store.readCheckpoint(intent.path, args.previous, signal, 'export');
    if (candidateRef) await store.readCheckpoint(intent.path, candidateRef, signal, 'export');
    await store.evidence(intent.path, args, 'export', signal, evidence => {
      if (canonicalDigest(provenanceManifest(evidence)) !== manifestDigest) throw new EvidenceFailure('source_changed');
    });
    const facts = await resolve(context, intent, args, state, readout);
    signal.throwIfAborted();
    if (args.planningClaim) {
      if (!planning) return deny('planning_claim_unverified');
      await planning.fence(readout.sql, args.planningClaim);
    }
    const reasoning = await store.authorizeStart(intent.path, intent.expectedRevision, window, turn, manifestDigest, nonce, readout, claim);
    return { ...facts, reasoning };
  };
}

// The registry proof of a claimed turn: its `effect.preplan_read` caller grant is the attempt's own binding for the turn's
// slot, looked up by (attempt, binding), never by tool alone (two Goals of one Product share the launcher). Any other
// request keeps the configured port.
const callerBinding = { synthesis: 'caller_preplan_synthesis', challenger: 'caller_preplan_challenger' } as const;
export function claimedEffectsPolicy(policy: EffectsPolicy, planning: Config['planning'], args: LaunchArguments): EffectsPolicy {
  const claim = args.planningClaim;
  if (!claim || !planning) return deny('planning_claim_unverified');
  const binding = args.role === 'synthesis' || args.role === 'challenger' ? callerBinding[args.role] : deny('planning_claim_role');
  return { gate: policy.gate, grant: async (context, request) => {
    if (request.operation !== 'effect.preplan_read') return policy.grant(context, request);
    const grant = await planning.grantOf(claim, binding);
    const resource = grant?.capability.resource;
    if (!grant || !resource || request.resource.kind !== 'tool' || resource.kind !== 'tool'
        || resource.resourceId !== request.resource.resourceId || !sameScope(resource.scope, request.resource.scope)) return undefined;
    return { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch };
  } };
}

export async function createReasoningActivity(config: Config): Promise<RunReasoning> {
  // The Brain gate is required: a composition passes createBrainTurns or the explicit NO_BRAIN opt-out.
  if (typeof config.brain !== 'function' && config.brain !== NO_BRAIN) throw new Error('brain_gate_required');
  requireEffectsPolicy(config.effectPolicy);
  const segment = await loadGraph();
  const { store, slots, launcher } = config;

  // Reconcile daemon-owned credential objects before accepting new admission.
  // Release only the exact durable slot bound into the inventory receipt.
  for (const recovery of await reconcileStartup(launcher, slots)) {
    const holder = slots.read(recovery.provider);
    if (!holder || holder.nonce !== recovery.slotNonce || holder.tenant !== recovery.tenant
        || holder.request !== recovery.request) continue;
    const turn = { provider: recovery.provider, tenant: holder.tenant, request: holder.request, nonce: holder.nonce };
    if (recovery.released) slots.releaseHeld(turn);
    else if (holder.state !== 'quarantined') slots.quarantine(turn);
  }

  const flush = (path: GoalPath) =>
    // A rejected or lost send leaves the same event available to claim again.
    store.deliverNotice(path, event =>
      withTimeout(() => config.notify({ ...event, code: Notice.parse(event.code) }), 2_000, 'notice_delivery_timeout'))
      .catch(() => false);
  const loadTurn = async (path: GoalPath, sequence: number, claimed: boolean, claim?: Turn) => {
    const result = await store.load(path, sequence, claimed, claim);
    if (result?.kind !== 'reconciliation_required') return result;
    await store.notice(path, sequence, result.attempt, result.provider, result.kind, undefined, claim?.incidentId);
    await flush(path);
    return result;
  };
  const prepare: NonNullable<RunReasoning['prepare']> = async ({ path, expectedRevision, commandId, turn: claim }) => {
    await flush(path);
    const loaded = await loadTurn(path, expectedRevision, false, claim);
    if (!loaded) return false;
    if (loaded.kind === 'reconciliation_required') return loaded.kind;
    const { turn } = loaded;
    const provider = turnRoute(turn).provider;
    if (slots.enqueue(provider, canonicalDigest(path.scope), commandId)) return true;
    await store.notice(path, expectedRevision, turn.attempt.deliveryAttemptId, provider, 'provider_busy');
    return false;
  };
  const perform = async (input: Parameters<RunReasoning>[0], turn: TurnRequest, ownerTask: OwnerTask, prePlan: boolean,
    critique?: CritiqueRequest, defer?: (notice: Notice) => void) => {
    const { path, expectedRevision: sequence, signal, turn: claim } = input;
    const { args, attempt, intent } = turn;
    const invocation = boundInvocation(turn);
    const route = turnRoute(turn);
    const prior = args.previous && await store.readCheckpoint(path, args.previous, signal);
    // A plan critique starts from its verified request. A graph Challenger
    // continues the preceding reasoning checkpoint.
    // A claimed create-origin synthesis is verified live before it may run without a preceding checkpoint.
    const planning = config.planning;
    const claimVerified = args.planningClaim === undefined ? false
      : planning ? await planning.verify(args.planningClaim, signal) : deny('planning_claim_unverified');
    const scratch = critique ? EMPTY_SCRATCH : nextScratch(prior, turn, claimVerified);

    const attemptId = attempt.deliveryAttemptId;
    const notify = async (code: Notice, failure?: LaunchFailure) => {
      defer?.(code);
      await store.notice(path, sequence, attemptId, route.provider, code, failure,
        code === 'reconciliation_required' ? claim?.incidentId : undefined);
    };
    const wait = (code: string): Extract<Outcome, { kind: 'wait' }> => ({ kind: 'wait', code, scratch });
    let manifest: ReturnType<typeof provenanceManifest> = [];
    let clarification: { recipient: Subject; search: DecisionNeed['search']; manifestDigest: string } | undefined;
    let decisionManifest: typeof manifest = [];
    const recheck = (deadline: AbortSignal) => store.evidence(path, args, 'citation', deadline, evidence => {
      if (canonicalDigest(provenanceManifest(evidence)) !== canonicalDigest(manifest)) throw new EvidenceFailure('source_changed');
      return evidence;
    });
    const persist = async (outcome: Outcome, receipt: Observation['receipt'] | null) => {
      signal.throwIfAborted();
      if (critique && outcome.kind === 'wait') {
        if (outcome.code === 'provider_quarantined' || outcome.code === 'budget_exhausted') return 'queued' as const;
        return { kind: 'invalid_input' as const, code: outcome.code };
      }
      if (outcome.kind !== 'wait') {
        await recheck(signal);
        if (outcome.kind === 'question' && clarification) {
          await store.collector.use(store.context, path, clarification.search, 'citation', signal, items => {
            decisionManifest = provenanceManifest(items);
            if (canonicalDigest(decisionManifest) !== clarification?.manifestDigest) return deny('decision_evidence_changed');
          });
        }
      }
      const checkpoint = await store.checkpoint({
        version: 1, graph: GRAPH_VERSION, path, sequence, args, invocation: invocation.invocationId, outcome, receipt, manifest,
        ...(outcome.kind === 'question' && clarification ? { clarification } : {}),
      }, [...manifest, ...decisionManifest], claim);
      return { kind: 'reasoned' as const, checkpoint, wait: outcome.kind === 'complete' ? null : {
        kind: outcome.kind === 'wait' ? 'timer' as const : outcome.kind,
        reference: checkpoint, epoch: sequence, deadline: new Date(Date.now() + 30 * 60_000).toISOString(),
        ...(outcome.kind === 'handoff' ? { recipientDigest: canonicalDigest(outcome.recipient) } : {}),
        ...(outcome.kind === 'question' && clarification ? { recipientDigest: canonicalDigest(clarification.recipient) } : {}),
      } };
    };

    const tenant = canonicalDigest(path.scope);
    const slot = slots.claim(route.provider, tenant, input.commandId, randomUUID());
    if (!slot) {
      await notify('provider_busy');
      return 'queued' as const;
    }
    const apiTurn = route.provider === 'openrouter' ? config.apiTurn : undefined;
    let releaseV1: (() => void) | null = null;
    let prepared: PreparedLaunch | undefined;
    let snapshot: Awaited<ReturnType<typeof makeSnapshot>> | undefined;
    let quarantine = false;
    let reserved = false;
    let confirmedCritique = false;
    let failure: LaunchFailure | undefined;
    // Heartbeats carry no input, process output, evidence or token.
    const pump = setInterval(() => { if (!signal.aborted) input.progress(); }, 750);
    try {
      if (route.provider === 'openrouter') {
        if (!apiTurn) {
          await notify('provider_unavailable');
          return 'queued' as const;
        }
      } else {
        releaseV1 = await config.v1Permit(route.provider);
        if (!releaseV1) {
          await notify('v1_reserved');
          return 'queued' as const;
        }
      }
      const selection = (item: LaunchArguments) => store.evidence(path, item, 'selection', signal, () => undefined);
      let preceding: Outcome | null = null;
      let candidateRef: EvidenceRef | undefined;
      let evidence: readonly Collected[];
      try {
        if (prior) await selection(prior.args);
        await selection(args);
        const brain = config.brain;
        if (typeof brain === 'function') {
          requireBrainEvidence(await brain({ path, role: args.role, critiqueRequestDigest: args.critiqueRequestDigest ?? null,
            deliveryAttemptId: attempt.deliveryAttemptId, evidence: [args.input, ...args.evidence] }, signal));
        }
        evidence = await store.evidence(path, args, 'assembly', signal, items => items);
        manifest = provenanceManifest(evidence);
        if (!critique) {
          const history = await precedingForPrompt(args.role, prior, evidence, ref => store.readCheckpoint(path, ref, signal));
          if (args.role === 'challenger' && (!history.candidateFamily || history.candidateFamily === route.family)) {
            await notify('independent_served_family_unverified', launchFailure(null, '', 'identity_unverified'));
            return 'queued';
          }
          preceding = history.preceding;
          candidateRef = history.candidateRef;
        }
        const unknowns = contextUnknowns(evidence, critique?.requirements ?? await config.requirements(path));
        if (unknowns.length) return await persist({ ...wait('context_material_unknown'), unknowns }, null);
      } catch (error) {
        signal.throwIfAborted();
        if (error instanceof EvidenceFailure && !['policy_unavailable', 'github_unavailable'].includes(error.code)) {
          return await persist(wait(error.code), null);
        }
        await notify('context_recovery_required');
        throw error;
      }
      if (critique && canonicalDigest([...manifest].sort((a, b) => a.ref.evidenceId < b.ref.evidenceId ? -1 : 1))
          !== critique.manifestDigest) return deny('critique_dispatch_binding_mismatch');
      const prompt = critique ? buildCritiquePrompt(ownerTask, critique, evidence)
        : buildReasoningPrompt(args.role, ownerTask, evidence, preceding, scratch.objection);
      if (prompt === null || Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) return await persist(wait('context_prompt_too_large'), null);
      if (!apiTurn) {
        snapshot = await makeSnapshot(config.root, args.snapshot, evidence, signal);
        try { prepared = await launcher.prepare(slot, args.role, snapshot.tree, prompt, signal,
          route.provider === 'openrouter' ? undefined : route); }
        catch (error) {
          signal.throwIfAborted();
          failure = error instanceof LauncherError ? error.failure : launchFailure(null);
          if (error instanceof PreStartLauncherError) {
            await notify('provider_unavailable', failure);
            return 'queued';
          }
          quarantine = true;
          await notify('provider_quarantined', failure);
          return persist(wait('provider_quarantined'), null);
        }
      }
      const launch = prepared;
      let apiStarted = false;
      const didStart = () => apiStarted || launch?.didStart() === true;
      signal.throwIfAborted();
      const manifestDigest = canonicalDigest(manifest);
      reserved = await store.reserve(path, sequence, config.window, turn, slot.nonce, manifestDigest, claim);
      if (!reserved) {
        await notify('budget_exhausted');
        return persist(wait('budget_exhausted'), null);
      }

      const effects = new Effects(config.broker, authorizeReasoningEvidence(store, config.resolveEffect, turn, config.window, manifestDigest, slot.nonce, signal, candidateRef, claim, config.planning),
        config.resolvePlanDigests, args.planningClaim ? claimedEffectsPolicy(config.effectPolicy, config.planning, args) : config.effectPolicy,
        input.checkWorkflowDispatch);
      let observation: Observation | undefined;
      let apiResult: Awaited<ReturnType<ApiTurn>> | undefined;
      let critiqueUsage: Observation['receipt'] | undefined;
      let critiqueAnswered = false;
      let confirmed = false;
      try {
        confirmed = await effects.dispatch(store.context, intent, attempt, args, async (_attempt, fence, deadline, checkLease) => {
          // The #43 start transaction just rechecked the exact export manifest.
          const execution = AbortSignal.any([deadline, signal]);
          // The effect deadline can win the race against Docker close/inspect.
          deadline.addEventListener('abort', () => { failure ??= launchFailure(null, '', 'timeout'); }, { once: true });
          const invoke = async () => {
            if (launch) {
              const response = await launch.start({ ...fence, checkLease }, execution);
              return { ...readCli(args.role, response.output, invocation.invocationId, response,
                route.provider === 'openrouter' ? undefined : route), code: response.code, stderr: response.stderr };
            }
            if (route.provider !== 'openrouter' || !apiTurn || (args.role !== 'investigator' && args.role !== 'synthesis')) return deny('invalid_reasoning_api_route');
            execution.throwIfAborted();
            apiStarted = true;
            apiResult = await apiTurn(args.role, prompt, execution, route);
            return { ...apiResult, advisoryProposal: undefined, code: null, stderr: '' };
          };
          const parsed = await invoke().catch((error: unknown) => {
            failure ??= error instanceof LauncherError ? error.failure : launchFailure(null);
            throw error;
          });
          failure = parsed.receipt.failure;
          if (critique) {
            critiqueUsage = parsed.receipt;
            if (!hasTerminalReceipt(parsed.receipt)) return { kind: 'response_lost' };
            const review = CritiqueReply.safeParse(parsed.proposal);
            const output = !failure && parsed.code === 0 && review.success ? review.data : null;
            const readback = { outcome: { kind: 'critique' as const, output }, receipt: parsed.receipt,
              requestDigest: canonicalDigest(critique) };
            await recheck(execution);
            await store.observeCritique(path, turn, readback, manifest, claim);
            critiqueAnswered = output !== null;
            return { kind: 'single_match', receipt: { evidenceId: attemptId, revision: attempt.sequence,
              digest: canonicalDigest(readback) } };
          }
          const served = providerVerifiedModel(parsed.receipt);
          const advisory = parsed.receipt.servedSource === 'attested_requested'
            && args.role === 'supervisor';
          const proposal = advisory ? parsed.advisoryProposal : parsed.proposal;
          let outcome: Outcome = wait(apiResult?.overReserve ? 'budget_exhausted' : 'provider_unavailable');
          if (failure?.openRouter?.stage === 'parse' && parsed.receipt.completedTurn) {
            outcome = wait('invalid_reasoning_output');
          }
          if (!failure && (apiResult || parsed.code === 0) && (advisory || (served?.provider === route.provider && served.model === route.model && served.family === route.family))) {
            try {
              const current = await recheck(execution);
              const decision = config.decision;
              const accepted = decision && await authorizeClarification(proposal, {
                context: store.context, path, collector: store.collector, signal: execution,
                owner: () => store.owner(path), decision: questionId => decision(path, questionId, execution),
              });
              clarification = accepted?.binding;
              if (clarification) {
                await store.collector.use(store.context, path, clarification.search, 'citation', execution, items => {
                  decisionManifest = provenanceManifest(items);
                  if (canonicalDigest(decisionManifest) !== clarification?.manifestDigest) return deny('decision_evidence_changed');
                });
              }
              outcome = await segment(() => Promise.resolve(evaluate({
                role: args.role, allowed: current.map(item => item.ref), evidence: current, scratch, epoch: sequence,
                recipient: role => config.recipient(path, role), ...(accepted ? { question: accepted.question } : {}),
              }, accepted?.reply ?? proposal)), execution);
            } catch (error) {
              const code = error instanceof EvidenceFailure ? error.code : 'invalid_reasoning_output';
              if (code === 'policy_unavailable' || code === 'github_unavailable') await notify('context_recovery_required');
              if (code === 'invalid_reasoning_output') {
                failure = launchFailure(apiResult ? 0 : parsed.code, parsed.stderr, 'cli_error');
                parsed.receipt.failure = failure;
              }
              clarification = undefined;
              decisionManifest = [];
              outcome = { kind: 'wait', code, scratch };
            }
          }
          observation = { outcome, receipt: parsed.receipt,
            ...(apiResult?.billedUsd !== undefined && { billedUsd: apiResult.billedUsd }) };
          await store.observe(path, sequence, turn, observation, [...manifest, ...decisionManifest], clarification?.search, claim);
          if (!hasTerminalReceipt(parsed.receipt)) return { kind: 'response_lost' };
          const receipt = { evidenceId: attemptId, revision: attempt.sequence, digest: canonicalDigest(observation) };
          return { kind: 'single_match', receipt };
        }, { invokeTimeoutMs: LAUNCH_MS, prePlan, recoveryShared: args.planningClaim !== undefined }) === 'confirmed';
      } catch (error) {
        const start = await store.attemptStart(turn);
        if (!didStart() && start !== 'started') {
          if (start === 'pending') {
            await effects.reconcile(store.context, attempt, () => Promise.resolve({ kind: 'proven_absence',
              receipt: { evidenceId: attemptId, revision: attempt.sequence, digest: canonicalDigest({ attempt, start }) } }));
          }
          await store.retryable(path, sequence, turn, claim);
          if (claim) throw error;
          return 'rejected';
        }
      } finally {
        // A receipt can survive a rejected/lost effect ack. Never replay it as a
        // fresh call. If there is no observed usage, preserve a reasoned unknown.
        if (didStart() && !observation && !critiqueUsage) failure ??= launchFailure(null);
        let receipt = critiqueUsage ?? observation?.receipt ?? apiResult?.receipt;
        if (!receipt && failure) receipt = { ...lost, failure };
        if (!receipt && !didStart()) receipt = { ...lost, raw: { source: 'unavailable', reason: 'pending_reconciliation' } };
        await store.settle(path, settlement(invocation, receipt, (critique ? critiqueAnswered : observation?.outcome.kind !== 'wait') && confirmed, apiResult?.billedUsd));
      }
      if (critique && confirmed) {
        confirmedCritique = true;
        if (!critiqueAnswered) {
          await notify('provider_unavailable', failure);
          await store.retryable(path, sequence, turn, claim);
          return 'queued' as const;
        }
        return await store.confirmedCritique(path, turn, signal) ?? deny('critique_readback_mismatch');
      }
      if (!confirmed || !observation) {
        await notify('reconciliation_required', failure);
        return deny('reasoning_effect_reconciliation_required');
      }
      if (observation.outcome.kind === 'wait' && (observation.outcome.code === 'provider_unavailable' || apiResult?.overReserve)) {
        await notify(apiResult?.overReserve ? 'budget_exhausted' : 'provider_unavailable', failure);
        if (apiResult?.overReserve) return persist(observation.outcome, observation.receipt);
        await store.retryable(path, sequence, turn, claim);
        return 'queued';
      }
      return await persist(observation.outcome, observation.receipt);
    } catch (error) {
      if (!reserved && error instanceof Error && error.message === 'role_route_changed') return 'queued';
      if (!claim && !reserved && !await store.hasPreparation(path, sequence, turn)) return 'rejected';
      throw error;
    } finally {
      clearInterval(pump);
      try {
        const stopped = !prepared || await prepared.cleanup();
        if (quarantine || !stopped) {
          slots.quarantine(slot);
          if (!quarantine) await notify('provider_quarantined', failure ?? launchFailure(null));
        } else {
          await snapshot?.dispose();
          if (confirmedCritique) {
            await store.releaseCritiqueLease(path, turn);
          }
          releaseV1?.();
          slots.releaseHeld(slot);
        }
      } catch {
        slots.quarantine(slot);
        throw new Error('reasoning_cleanup_requires_reconciliation');
      }
      if (!signal.aborted) await flush(path);
    }
  };
  const run: RunReasoning = async input => {
    const { path, expectedRevision, signal, turn: claim } = input;
    const loaded = await loadTurn(path, expectedRevision, true, claim).catch(error => {
      if (!claim && error instanceof Error && error.message === 'stale_reasoning_turn') return null;
      throw error;
    });
    if (!loaded) return 'queued';
    if (loaded.kind === 'reconciliation_required') return loaded.kind;
    const { turn, ownerTask, prePlan } = loaded;
    const requestDigest = turn.args.critiqueRequestDigest;
    if (!requestDigest) {
      const result = await perform(input, turn, ownerTask, prePlan);
      if (typeof result !== 'string' && result.kind === 'confirmed') return deny('unexpected_critique_readback');
      return result;
    }
    const runtime = config.critique;
    const selected = await runtime?.resolve(path, requestDigest, signal);
    if (!runtime || !selected) return deny('critique_request_unavailable');
    const dispatch: CritiqueDispatch = {
      async run(_context, request) {
        requireCritiqueTurn(request, baseTurn(turn));
        const existing = await store.confirmedCritique(path, turn, signal);
        if (existing) return existing;
        let reason: Notice | undefined;
        const result = await perform(input, turn, ownerTask, prePlan, request, notice => { reason = notice; });
        if (typeof result !== 'string' && (result.kind === 'confirmed' || result.kind === 'invalid_input')) return result;
        if (reason === 'provider_busy' || reason === 'provider_unavailable' || reason === 'v1_reserved'
            || reason === 'budget_exhausted' || reason === 'provider_quarantined') return { kind: 'unavailable', reason };
        if (result === 'rejected') return { kind: 'invalid_input', code: 'stale_reasoning_turn' };
        return { kind: 'unconfirmed' };
      },
      async queueAndNotify(_context, _request, reason) {
        await store.notice(path, expectedRevision, turn.attempt.deliveryAttemptId, 'claude', reason);
        if (!signal.aborted) await flush(path);
      },
    };
    const result = await runtime.critic.review(store.context, selected.candidate, selected.authority, signal, { requestDigest, dispatch });
    // Keep a capacity waiter's place. Other outcomes no longer need a place
    // in the queue, but a temporary deferral can retry the same command ID.
    if (result.kind !== 'queued' || result.reason !== 'provider_busy') {
      slots.withdrawQueued('claude', canonicalDigest(path.scope), input.commandId);
    }
    if (result.kind === 'invalid_input') return result;
    if (result.kind === 'queued') return 'queued';
    if (result.kind !== 'reviewed') return deny('reasoning_effect_reconciliation_required');
    const confirmed = await store.confirmedCritique(path, turn, signal);
    if (!confirmed) return deny('critique_readback_mismatch');
    return { kind: 'reasoned', checkpoint: confirmed.receipt.receipt, wait: null };
  };
  const cancelWaiter = (commandId: string) => {
    const tenant = canonicalDigest(store.context.principal.scope);
    for (const provider of ['codex', 'claude', 'openrouter'] as const) slots.cancelQueued(provider, tenant, commandId);
  };
  const relayNotices = async (environmentId: string, signal: AbortSignal) => {
    let after = '';
    while (!signal.aborted) {
      const paths = await store.pendingNoticeGoals(environmentId, after);
      for (const path of paths) {
        if (signal.aborted) return;
        await flush(path);
        after = path.goalId;
      }
      if (paths.length < 32) return;
    }
  };
  return Object.assign(run, { prepare, cancelWaiter, relayNotices });
}

// Keep local authorization on its own cadence while a Temporal query is outstanding.
function pilotMonitor(signal: AbortSignal, check: () => Promise<unknown>, stop: (error: unknown) => void) {
  let checking = false;
  return setInterval(() => {
    if (checking || signal.aborted) return;
    checking = true;
    void check().catch(stop).finally(() => { checking = false; });
  }, 250);
}

// The API call starts only after the fresh-goal effect and its reservation commit.
export async function runPilotPlannerActivity(input: Parameters<typeof import('../persistence/effects.ts').startPilotPlanner>[0],
  api: ApiTurn, prompt: string, checkStart?: (signal: AbortSignal) => Promise<void>) {
  if (Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) return deny('context_prompt_too_large');
  const { startPilotPlanner } = await import('../persistence/effects.ts');
  const lease = await startPilotPlanner(input);
  const remaining = Math.floor(lease.deadline - performance.now());
  if (remaining <= 0) return deny('pilot_planning_deadline');
  const stopped = new AbortController();
  const signal = AbortSignal.any([input.signal, stopped.signal, AbortSignal.timeout(remaining)]);
  const local = pilotMonitor(signal, async () => {
    await checkStart?.(signal);
    await lease.checkLeaseState(signal);
  }, error => stopped.abort(error));
  try {
    await checkStart?.(signal);
    await lease.checkLease(signal, true);
    signal.throwIfAborted();
    const monitor = pilotMonitor(signal, () => lease.checkLeaseWorkflow(signal), error => stopped.abort(error));
    try { return { invocation: lease.invocation, result: await api('synthesis', prompt, signal) }; }
    finally { clearInterval(monitor); }
  } finally {
    clearInterval(local);
    stopped.abort();
  }
}

export async function runPilotCriticActivity(input: Parameters<typeof import('../persistence/effects.ts').startPilotCritic>[0],
  binding: Parameters<typeof import('../persistence/effects.ts').startPilotCritic>[1], launch: PreparedLaunch,
  checkStart: (signal: AbortSignal, dispatch: boolean) => Promise<void>) {
  const { startPilotCritic, PilotFenceIndeterminate } = await import('../persistence/effects.ts');
  const lease = await startPilotCritic(input, binding).catch(async (error: unknown) => {
    await launch.cleanup().catch(() => false);
    throw error;
  });
  const stopped = new AbortController();
  const remaining = Math.max(0, Math.floor(lease.deadline - performance.now()));
  const signal = AbortSignal.any([input.signal, stopped.signal, AbortSignal.timeout(remaining)]);
  let startFenceDenied = false;
  let dispatchAttempted = false;
  const recordDenial = (error: unknown, lifetime: AbortSignal) => {
    const expired = error instanceof Error && error.message === 'pilot_planning_deadline';
    if (!expired && !(error instanceof PilotFenceIndeterminate) && !lifetime.aborted) startFenceDenied = true;
  };
  const checkLease = async (signal: AbortSignal, dispatch = false) => {
    signal.throwIfAborted();
    if (performance.now() >= lease.deadline) return deny('pilot_planning_deadline');
    try {
      await checkStart(signal, dispatch);
      await lease.checkLease(signal, dispatch, () => { dispatchAttempted = true; });
    } catch (error) {
      recordDenial(error, signal);
      throw error;
    }
    signal.throwIfAborted();
  };
  const stop = (error: unknown) => {
    recordDenial(error, signal);
    stopped.abort(error);
  };
  const local = pilotMonitor(signal, async () => {
    await checkStart(signal, false);
    await lease.checkLeaseState(signal);
  }, stop);
  const monitor = pilotMonitor(signal, () => lease.checkLeaseWorkflow(signal), stop);
  try {
    await checkLease(signal);
    const { attemptId, leaseId, leaseEpoch } = lease;
    const response = await launch.start({ attemptId, leaseId, leaseEpoch, checkLease: signal => checkLease(signal),
      beforeDispatch: async signal => {
        // A lost reply from the dispatch fence is ambiguous, even if cleanup succeeds.
        await checkLease(signal, true);
      } }, signal);
    const parsed = readCli('challenger', response.output, lease.attemptId, response, binding.route);
    const output = CritiqueReply.safeParse(parsed.proposal);
    const observation = hasTerminalReceipt(parsed.receipt) || parsed.receipt.raw.source === 'claude_result'
      ? { receipt: parsed.receipt, output: output.success && response.code === 0 ? output.data : null } : undefined;
    const error: unknown = signal.aborted ? signal.reason : undefined;
    return { lease, observation, error, stopped: await launch.cleanup() };
  } catch (error) {
    const clean = await launch.cleanup().catch(() => false);
    const reason: unknown = signal.aborted ? signal.reason : error;
    const observation = clean && !dispatchAttempted ? {
      output: null,
      receipt: { ...lost, raw: { source: 'unavailable' as const, reason: 'not_reported' as const } },
      neverStarted: true as const,
      ...(startFenceDenied ? { startFenceDenied: true as const } : {}),
    } : undefined;
    return { lease, observation, stopped: clean, error: reason };
  } finally {
    clearInterval(monitor);
    clearInterval(local);
    stopped.abort();
  }
}
