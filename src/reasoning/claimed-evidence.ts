import { goalArtifactCollector } from '../context/artifacts.ts';
import type { ArtifactDecryptor } from '../persistence/brain.ts';
import type { Collected, ContextCollector, DenialReceipt } from '../context/collection.ts';
import { ScopedEvidence } from '../context/collection.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, sameGoal, sameScope } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../planning/telegram-planning-manifest.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import { PolicyGate } from '../persistence/policy.ts';
import type { PrincipalBroker } from '../persistence/policy.ts';
import type { ConnectionPool, Sql } from '../persistence/postgres.ts';
import { TelegramPlanningAttempts } from '../persistence/telegram-planning-claim.ts';
import type { PlanningClaimRef } from '../persistence/telegram-planning-claim.ts';
import { ClaimedDirectInput } from '../persistence/telegram-planning-input.ts';
import type { DirectInputUse } from '../persistence/telegram-planning-input.ts';
import { buildClaimedTurn, TelegramPlanningTurns } from '../persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../persistence/telegram-planning-turns.ts';
import { Commands } from '../persistence/commands.ts';
import type { CommandAuthority } from '../persistence/commands.ts';
import { claimedCommandAuthority } from '../persistence/telegram-planning-authority.ts';
import type { ClaimedPlanPorts } from '../persistence/telegram-planning-authority.ts';
import type { PlanningClaimReceipt } from '../persistence/telegram-planning-claim.ts';
import { claimedSynthesisContext } from '../planning/telegram-synthesis-prompt.ts';
import type { RouteSelection } from './routes.ts';

// TGP-P1b (#574, tgp1b-intake-design.md §1, §3): the per-attempt claimed evidence reader. One `use` surface (the
// collector's) for the synthesis export, assembly, citation revalidation and critique: the stored turn's direct input goes
// through the 0128 definer under the Owner-signed authorization, every other ref through the worker's own goal-artifact
// collector with a grant port that answers only `evidence.export/verify` and `evidence.read/reason` on the signed Brain
// with the attempt's pins. The stage never picks a destination: `export` discloses to the slot bound at construction
// (synthesis or challenger); every other stage reads under the citation authorization. Items come back in request order.
export type ClaimedEvidenceInput = {
  broker: PrincipalBroker<unknown>; worker: TenantContext; binding: () => PlanningClaimsBinding; claims: TelegramPlanningClaims;
  planning: Pick<TelegramPlanningAttempts, 'grantOf'>; claim: Pick<PlanningClaimRef, 'attemptId' | 'planId' | 'grantId'>;
  goal: GoalPath; turn: Pick<ClaimedTurn, 'input' | 'evidence'>; exportUse: Extract<DirectInputUse, 'synthesis' | 'challenger'>;
  // The snapshot key's `open` only: the intake key is never needed (the input is rebuilt and digest-checked).
  open: ArtifactDecryptor;
  denials?: (denial: DenialReceipt) => void;
  // TGP-P1b I6c (tgp1b-i6c-design.md §2): the export stage's live signed destination check (the factory always sets it).
  // Every export, of the direct input or of files only, discloses only while it resolves true.
  destination?: () => Promise<boolean>;
};
type Stage = Parameters<ContextCollector['use']>[3];

// No recovery path for a claimed attempt: a file without a current binding is denied, never re-bound.
const noRecovery = { connect: () => Promise.reject(new Error('claimed_evidence_no_recovery')) } as unknown as ConnectionPool;

// The claimed attempt's evidence grant port: only this worker, the signed Brain in the Goal's scope, and exactly the
// pairs `evidence.export/verify` (the attempt's export pin) and `evidence.read/reason` (its read pin). Any other pair,
// including the right purpose under the wrong operation, answers no grant without a lookup; nothing falls back to the
// worker's generic grant port.
export function claimedEvidenceGrant(input: Pick<ClaimedEvidenceInput, 'worker' | 'claims' | 'goal' | 'planning' | 'claim'>): IngressPolicy['grant'] {
  const { worker, claims, goal } = input;
  const signedBrain = claims.providerGrantPolicy.brainId;
  return async (caller, request) => {
    const pair = `${request.operation}/${request.purpose}`;
    if (caller !== worker || request.resource.kind !== 'brain' || request.resource.resourceId !== signedBrain
        || !sameScope(request.resource.scope, goal.scope) || (pair !== 'evidence.export/verify' && pair !== 'evidence.read/reason')) {
      return undefined;
    }
    const grant = await input.planning.grantOf({ attemptId: input.claim.attemptId },
      pair === 'evidence.export/verify' ? 'caller_evidence_export' : 'caller_evidence_read');
    return grant && { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch };
  };
}

export function claimedEvidenceReader(input: ClaimedEvidenceInput) {
  const { worker, goal, turn } = input;
  const files = new Set(turn.evidence.map(item => canonicalDigest(ScopedEvidence.parse(item))));
  const inputKey = canonicalDigest(ScopedEvidence.parse(turn.input));
  const policy: IngressPolicy = { gate: new PolicyGate(input.broker), grant: claimedEvidenceGrant(input) };
  const collector = goalArtifactCollector(input.broker.transactions, input.open, {
    purposes: { read: 'reason', export: 'verify' }, receipt: input.denials ?? (() => {}), policy,
    // Export consent: this worker, this Goal, and only the stored turn's own snapshot files.
    consent: (caller, path, item) => Promise.resolve(caller === worker && sameGoal(path, goal) && files.has(canonicalDigest(item))),
    recovery: { pool: noRecovery, origin: () => Promise.resolve(undefined) },
  });
  const direct = new ClaimedDirectInput(input.broker.transactions, worker, input.binding);

  async function use<T>(context: TenantContext, target: GoalPath, items: readonly ScopedEvidence[], stage: Stage, signal: AbortSignal,
    consume: (items: readonly Collected[], signal: AbortSignal, sql?: Sql) => T | Promise<T>, checkpoint?: EvidenceRef): Promise<T> {
    if (context !== worker || !sameGoal(target, goal) || checkpoint !== undefined) return deny('claimed_evidence_binding');
    const keys = items.map(item => canonicalDigest(ScopedEvidence.parse(item)));
    if (new Set(keys).size !== keys.length || keys.some(key => key !== inputKey && !files.has(key))) return deny('claimed_evidence_binding');
    const fileItems = items.filter((_, index) => keys[index] !== inputKey);
    const collected = fileItems.length
      ? await collector.use(worker, goal, fileItems, stage, signal, rows => rows) : [];
    const directItem = keys.includes(inputKey) ? await direct.read(input.claim, stage === 'export' ? input.exportUse : 'citation') : undefined;
    if (directItem && canonicalDigest(directItem.ref) !== canonicalDigest(turn.input.ref)) return deny('claimed_evidence_binding');
    // After the reads (their own fence and grant denials keep their codes) and before anything reaches `consume`, the only
    // path to a provider prompt.
    if (stage === 'export' && input.destination && await input.destination() !== true) return deny('claimed_evidence_destination');
    let next = 0;
    const ordered = keys.map(key => key === inputKey ? directItem! : collected[next++]!);
    signal.throwIfAborted();
    return consume(ordered.map(({ ref, provenance, bytes }) => ({ ref, provenance, bytes })), signal);
  }
  return { use };
}
export type ClaimedEvidenceReader = ReturnType<typeof claimedEvidenceReader>;

// tgp1b-intake-design.md §1: the synthesis slot's pre-spend path. Export the stored facts' direct input and snapshot files
// through the claimed reader (turn order), build the prompt from those exact values, bind the evidence manifest and
// prompt digests into the canonical turn and store it before any start. A restart repeats every step: an equal export
// returns the stored turn; another manifest or prompt parks (`turn_context_changed`), never replaces it. A park here
// spends nothing: no start, no reservation, no provider call, no handoff.
export type ClaimedSynthesisPreparation = { kind: 'ready'; turn: ClaimedTurn; turnDigest: string; prompt: string }
  | { kind: 'parked'; code: string };
export async function prepareClaimedSynthesis(input: Omit<ClaimedEvidenceInput, 'turn' | 'exportUse' | 'claim'> & {
  turns: Pick<TelegramPlanningTurns, 'facts' | 'prepare'>; receipt: PlanningClaimReceipt; route: RouteSelection; signal: AbortSignal;
  // The reader for this preparation: the production Activity passes its factory's reader (tgp1b-i6c-design.md §2), tests
  // a reader over fakes; absent, `claimedEvidenceReader` over this input.
  reader?: (input: ClaimedEvidenceInput) => Pick<ClaimedEvidenceReader, 'use'> | Promise<Pick<ClaimedEvidenceReader, 'use'>>;
}): Promise<ClaimedSynthesisPreparation> {
  const { receipt, claims, signal } = input;
  const claim = { attemptId: receipt.attemptId, planId: receipt.planId, grantId: receipt.grant.grantId, grantSetDigest: receipt.grantSetDigest };
  const facts = await input.turns.facts(claim, signal);
  if (!facts) return { kind: 'parked', code: 'snapshot_missing' };
  if (facts.goalId !== input.goal.goalId) return deny('claimed_evidence_binding');
  const evidence = facts.files.map(file => file.evidence);
  const reader = await (input.reader ?? claimedEvidenceReader)({ ...input, claim, turn: { input: facts.input, evidence }, exportUse: 'synthesis' });
  const items = await reader.use(input.worker, input.goal, [facts.input, ...evidence], 'export', signal, collected => collected);
  const context = claimedSynthesisContext(claims, input.binding(), items, receipt.requestRevision);
  if ('park' in context) return { kind: 'parked', code: context.park };
  const turn = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: input.route,
    context: { manifestDigest: context.manifestDigest, promptDigest: context.promptDigest } });
  const prepared = await input.turns.prepare(turn, signal);
  if (prepared.kind === 'parked') return prepared;
  return { kind: 'ready', turn: prepared.turn, turnDigest: prepared.turnDigest, prompt: context.prompt };
}

// TGP-P1b I6c (#574, tgp1b-i6c-design.md §2, tgp1b-intake-design.md §3): the per-attempt claimed evidence factory, built in
// the reasoning runtime once the worker is resolved. Each Activity asks it for the reader of one attempt and slot: the
// factory reads the live sealed facts first (the direct input and the pinned snapshot refs), so the first synthesis
// export needs no prepared turn; once the slot's turn is stored, a reader is issued only while the sealed facts equal it.
// The export destination is the role's live signed launcher, checked at every export. The same factory's ports go to the
// worker `Commands` (claimedCommandAuthority), whose review reads on the publish transaction itself. Missing ports fail
// closed at construction.
export type ClaimedEvidenceFactoryPorts = Readonly<{
  broker: PrincipalBroker<unknown>; worker: TenantContext; binding: () => PlanningClaimsBinding; open: ArtifactDecryptor;
  planning: Pick<TelegramPlanningAttempts, 'grantOf'>; turns: Pick<TelegramPlanningTurns, 'facts' | 'read' | 'destination'>;
  denials?: (denial: DenialReceipt) => void;
  // Tests only: the publish transaction's barrier once it holds the attempt's fences (ClaimedPlanPorts.afterFence).
  afterFence?: ClaimedPlanPorts['afterFence'];
}>;
export type ClaimedReaderRequest = Readonly<{ claim: PlanningClaimRef; claims: TelegramPlanningClaims; goal: GoalPath;
  role: 'synthesis' | 'challenger'; signal: AbortSignal }>;

export function claimedEvidenceFactory(ports: ClaimedEvidenceFactoryPorts) {
  if (typeof ports.open !== 'function' || typeof ports.binding !== 'function' || typeof ports.turns?.facts !== 'function'
      || typeof ports.turns.read !== 'function' || typeof ports.turns.destination !== 'function'
      || typeof ports.planning?.grantOf !== 'function') {
    throw new Error('claimed_evidence_ports_required');
  }
  const commandPorts: ClaimedPlanPorts = Object.freeze({ binding: ports.binding, open: ports.open,
    ...(ports.afterFence && { afterFence: ports.afterFence }) });
  // Every slot's turn is built from the same sealed facts (buildClaimedTurn), so the stored synthesis turn is the one each
  // later reader is checked against; a challenger reader before a stored synthesis turn denies (critique follows synthesis).
  async function reader({ claim, claims, goal, role, signal }: ClaimedReaderRequest): Promise<ClaimedEvidenceReader> {
    const facts = await ports.turns.facts(claim, signal) ?? deny('snapshot_missing');
    if (facts.goalId !== goal.goalId) return deny('claimed_evidence_binding');
    const turn = { input: facts.input, evidence: facts.files.map(file => file.evidence) };
    const stored = await ports.turns.read(claim, 'synthesis');
    if (stored ? canonicalDigest({ input: stored.input, evidence: stored.evidence }) !== canonicalDigest(turn)
      : role !== 'synthesis') {
      return deny('claimed_evidence_binding');
    }
    const signed = claims.providerGrantPolicy.launchers[role];
    const destination = async () => {
      const live = await ports.turns.destination(claim, role, signal);
      return live !== undefined && canonicalDigest(live) === canonicalDigest(signed);
    };
    return claimedEvidenceReader({ broker: ports.broker, worker: ports.worker, binding: ports.binding, claims,
      planning: ports.planning, claim, goal, turn, exportUse: role, open: ports.open, destination,
      ...(ports.denials && { denials: ports.denials }) });
  }
  return { commandPorts, reader };
}
export type ClaimedEvidenceFactory = ReturnType<typeof claimedEvidenceFactory>;

// The reasoning worker's claimed composition (tgp1b-i6c-design.md §2): one factory per worker, its ports wired into the
// worker `Commands` through claimedCommandAuthority. Without claimed ports there is no factory, and Commands denies a
// claimed plan ID (no generic fallback).
export function claimedPlanningComposition<C>(input: Readonly<{ broker: PrincipalBroker<C>; worker: TenantContext;
  policy: ConstructorParameters<typeof Commands>[1]; intake: ConstructorParameters<typeof Commands>[2];
  authority: CommandAuthority | undefined; ports: ClaimedPlanPorts | undefined; denials?: (denial: DenialReceipt) => void }>) {
  const { worker, ports } = input;
  // The reader uses only the broker's transactions and its policy gate, never the credential verifier's input type.
  const broker = input.broker as unknown as PrincipalBroker<unknown>;
  const evidence = ports && claimedEvidenceFactory({ broker, worker, binding: ports.binding, open: ports.open,
    planning: new TelegramPlanningAttempts(broker.transactions, worker, ports.binding),
    turns: new TelegramPlanningTurns(broker.transactions, worker, ports.binding), ...(input.denials && { denials: input.denials }),
    ...(ports.afterFence && { afterFence: ports.afterFence }) });
  const commands = new Commands(broker.transactions, input.policy, input.intake, claimedCommandAuthority(input.authority, evidence?.commandPorts));
  return { commands, evidence };
}
