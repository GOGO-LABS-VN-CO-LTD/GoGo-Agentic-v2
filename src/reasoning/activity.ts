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
import { Effects } from '../persistence/effects.ts';
import type { ResolveEffect } from '../persistence/effects.ts';
import type { ResolvePlanDigests } from '../persistence/commands.ts';
import { withTimeout } from '../persistence/postgres.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import type { RunReasoning } from '../temporal/activities.ts';
import { LauncherError } from '../launcher/docker.ts';
import type { DockerLauncher, PreparedLaunch } from '../launcher/docker.ts';
import { makeSnapshot } from '../launcher/snapshot.ts';
import type { ProviderSlots } from '../launcher/slots.ts';
import type { Provider } from '../launcher/pins.ts';
import { evaluate, GRAPH_VERSION, loadGraph } from './graph.ts';
import type { Outcome } from './graph.ts';
import { hasTerminalReceipt, lost, readCli, settlement } from './receipt.ts';
import { buildReasoningPrompt, precedingForPrompt } from './prompt.ts';
import { launcherTool, LAUNCH_MS, ROUTES } from './routes.ts';
import type { Role } from './routes.ts';
import { LaunchArguments, nextScratch } from './store.ts';
import type { Observation, ReasoningStore, TurnRequest } from './store.ts';

const Notice = z.enum(['provider_busy','v1_reserved','budget_exhausted','provider_unavailable','provider_quarantined',
  'reconciliation_required','context_recovery_required','independent_served_family_unverified']);
type Notice = z.infer<typeof Notice>;
type Config = {
  store: ReasoningStore; broker: ConnectionBroker; resolveEffect: ResolveEffect; resolvePlanDigests: ResolvePlanDigests; slots: ProviderSlots; launcher: DockerLauncher; root: string; window: string;
  requirements(path: GoalPath): Promise<ContextRequirements>;
  decision?: (path: GoalPath, questionId: string, signal: AbortSignal) => Promise<DecisionNeed | undefined>;
  recipient(path: GoalPath, role: Role): Subject;
  // A trusted operator adapter ensures the shared V1 credential slot and measured host reserve.
  v1Permit(provider: Provider): Promise<(() => void) | null>;
  notify(event: { path: GoalPath; provider: Provider; code: Notice; attempt: string; eventId: string; failure?: LaunchFailure | null }): Promise<void>;
};

// Pass this adapter to Effects for the dedicated read-only tool. #43 invokes
// it again in its start transaction, after asynchronous launch preparation.
export function authorizeReasoningEvidence(store: ReasoningStore, resolve: ResolveEffect, turn: TurnRequest,
  window: string, manifestDigest: string, nonce: string, parent: AbortSignal, candidateRef?: EvidenceRef, claim?: Turn): ResolveEffect {
  return async (context, intent, input, state, readout) => {
    if (context !== store.context) return deny('wrong_reasoning_context');
    const args = LaunchArguments.parse(input);
    if (args.grantEpoch !== state.scopeEpoch) return deny('stale_reasoning_grant_epoch');
    const { provider } = ROUTES[args.role];
    const expected = launcherTool(provider);
    const { capability, tool } = intent.approvedAction;
    const registered = readout.manifest;
    if (!tool || !registered || registered.approvalClass !== 'read_only' || canonicalDigest(registered) !== tool.manifestHash
        || tool.manifestId !== expected.manifestId || tool.manifestVersion !== expected.manifestVersion
        || tool.argumentSchemaVersion !== expected.argumentSchemaVersion || tool.destination !== expected.destination
        || capability.capabilityId !== expected.capabilityId || capability.action !== 'read'
        || capability.purpose !== expected.purpose || capability.exportAllowed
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
    const reasoning = await store.authorizeStart(intent.path, intent.expectedRevision, window, turn, manifestDigest, nonce, readout, claim);
    return { ...facts, reasoning };
  };
}

export async function createReasoningActivity(config: Config): Promise<RunReasoning> {
  const segment = await loadGraph();
  const { store, slots, launcher } = config;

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
    const provider = ROUTES[turn.args.role].provider;
    if (slots.enqueue(provider, canonicalDigest(path.scope), commandId)) return true;
    await store.notice(path, expectedRevision, turn.attempt.deliveryAttemptId, provider, 'provider_busy');
    return false;
  };
  const run: RunReasoning = async input => {
    const { path, expectedRevision: sequence, signal, turn: claim } = input;
    const loaded = await loadTurn(path, sequence, true, claim).catch(error => {
      if (!claim && error instanceof Error && error.message === 'stale_reasoning_turn') return null;
      throw error;
    });
    if (!loaded) return 'queued';
    if (loaded.kind === 'reconciliation_required') return loaded.kind;
    const { turn, ownerTask } = loaded;
    const { args, attempt, invocation, intent } = turn;
    const route = ROUTES[args.role];
    const prior = args.previous && await store.readCheckpoint(path, args.previous, signal);
    const scratch = nextScratch(prior, turn);

    const attemptId = attempt.deliveryAttemptId;
    const notify = async (code: Notice, failure?: LaunchFailure) => {
      await store.notice(path, sequence, attemptId, route.provider, code, failure, code === 'reconciliation_required' ? claim?.incidentId : undefined);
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
      return 'queued';
    }
    let releaseV1: (() => void) | null = null;
    let prepared: PreparedLaunch | undefined;
    let snapshot: Awaited<ReturnType<typeof makeSnapshot>> | undefined;
    let quarantine = false;
    let reserved = false;
    let failure: LaunchFailure | undefined;
    // Heartbeats carry no input, process output, evidence or token.
    const pump = setInterval(() => { if (!signal.aborted) input.progress(); }, 750);
    try {
      releaseV1 = await config.v1Permit(route.provider);
      if (!releaseV1) {
        await notify('v1_reserved');
        return 'queued';
      }
      const selection = (item: LaunchArguments) => store.evidence(path, item, 'selection', signal, () => undefined);
      let preceding: Outcome | null = null;
      let candidateRef: EvidenceRef | undefined;
      let evidence: readonly Collected[];
      try {
        if (prior) await selection(prior.args);
        await selection(args);
        evidence = await store.evidence(path, args, 'assembly', signal, items => items);
        manifest = provenanceManifest(evidence);
        const history = await precedingForPrompt(args.role, prior, evidence, ref => store.readCheckpoint(path, ref, signal));
        if (args.role === 'challenger' && (!history.candidateFamily || history.candidateFamily === route.family)) {
          await notify('independent_served_family_unverified', launchFailure(null, '', 'identity_unverified'));
          return 'queued';
        }
        preceding = history.preceding;
        candidateRef = history.candidateRef;
        const unknowns = contextUnknowns(evidence, await config.requirements(path));
        if (unknowns.length) return await persist({ ...wait('context_material_unknown'), unknowns }, null);
      } catch (error) {
        signal.throwIfAborted();
        if (error instanceof EvidenceFailure && !['policy_unavailable', 'github_unavailable'].includes(error.code)) {
          return await persist(wait(error.code), null);
        }
        await notify('context_recovery_required');
        throw error;
      }
      const prompt = buildReasoningPrompt(args.role, ownerTask, evidence, preceding, scratch.objection);
      if (prompt === null) return await persist(wait('context_prompt_too_large'), null);
      snapshot = await makeSnapshot(config.root, args.snapshot, evidence, signal);
      try { prepared = await launcher.prepare(slot, args.role, snapshot.tree, prompt); }
      catch (error) {
        quarantine = true;
        failure = error instanceof LauncherError ? error.failure : launchFailure(null);
        await notify('provider_quarantined', failure);
        return persist(wait('provider_quarantined'), null);
      }
      const launch = prepared;
      signal.throwIfAborted();
      const manifestDigest = canonicalDigest(manifest);
      reserved = await store.reserve(path, sequence, config.window, turn, slot.nonce, manifestDigest, claim);
      if (!reserved) {
        await notify('budget_exhausted');
        return persist(wait('budget_exhausted'), null);
      }

      const effects = new Effects(config.broker, authorizeReasoningEvidence(store, config.resolveEffect, turn, config.window, manifestDigest, slot.nonce, signal, candidateRef, claim),
        config.resolvePlanDigests, input.checkWorkflowDispatch);
      let observation: Observation | undefined;
      let confirmed = false;
      try {
        confirmed = await effects.dispatch(store.context, intent, attempt, args, async (_attempt, fence, deadline) => {
          // The #43 start transaction just rechecked the exact export manifest.
          const execution = AbortSignal.any([deadline, signal]);
          // The effect deadline can win the race against Docker close/inspect.
          deadline.addEventListener('abort', () => { failure ??= launchFailure(null, '', 'timeout'); }, { once: true });
          let response;
          try { response = await launch.start(fence, execution); }
          catch (error) {
            failure ??= error instanceof LauncherError ? error.failure : launchFailure(null);
            throw error;
          }
          const parsed = readCli(args.role, response.output, invocation.invocationId, response);
          failure = parsed.receipt.failure;
          const served = providerVerifiedModel(parsed.receipt);
          const advisory = parsed.receipt.servedSource === 'attested_requested'
            && (args.role === 'investigator' || args.role === 'supervisor');
          const proposal = advisory ? parsed.advisoryProposal : parsed.proposal;
          let outcome: Outcome = wait('provider_unavailable');
          if (!failure && response.code === 0 && (advisory || (served?.model === route.model && served.family === route.family))) {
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
                failure = launchFailure(response.code, response.stderr, 'cli_error');
                parsed.receipt.failure = failure;
              }
              clarification = undefined;
              decisionManifest = [];
              outcome = { kind: 'wait', code, scratch };
            }
          }
          observation = { outcome, receipt: parsed.receipt };
          await store.observe(path, sequence, turn, observation, [...manifest, ...decisionManifest], clarification?.search, claim);
          if (!hasTerminalReceipt(parsed.receipt)) return { kind: 'response_lost' };
          const receipt = { evidenceId: attemptId, revision: attempt.sequence, digest: canonicalDigest(observation) };
          return { kind: 'single_match', receipt };
        }, { invokeTimeoutMs: LAUNCH_MS }) === 'confirmed';
      } catch (error) {
        const start = await store.attemptStart(turn);
        if (!launch.didStart() && start !== 'started') {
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
        if (launch.didStart() && !observation) failure ??= launchFailure(null);
        let receipt = observation?.receipt;
        if (!receipt && failure) receipt = { ...lost, failure };
        if (!receipt && !launch.didStart()) receipt = { ...lost, raw: { source: 'unavailable', reason: 'pending_reconciliation' } };
        await store.settle(path, settlement(invocation, receipt, observation?.outcome.kind !== 'wait' && confirmed));
      }
      if (!confirmed || !observation) {
        await notify('reconciliation_required', failure);
        return deny('reasoning_effect_reconciliation_required');
      }
      if (observation.outcome.kind === 'wait' && observation.outcome.code === 'provider_unavailable') {
        await notify('provider_unavailable', failure);
        await store.retryable(path, sequence, turn, claim);
        return 'queued';
      }
      return await persist(observation.outcome, observation.receipt);
    } catch (error) {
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
          releaseV1?.();
          slots.release(slot);
        }
      } catch {
        slots.quarantine(slot);
        throw new Error('reasoning_cleanup_requires_reconciliation');
      }
      if (!signal.aborted) await flush(path);
    }
  };
  const cancelWaiter = (commandId: string) => {
    const tenant = canonicalDigest(store.context.principal.scope);
    for (const provider of ['codex', 'claude'] as const) slots.cancelQueued(provider, tenant, commandId);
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
