import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { ModelIdentitySchema, deny, digest, id, sameScope, timestamp } from '../contracts/scope.ts';
import { providerVerifiedModel } from '../contracts/cli.ts';
import { UsageLedgerRecordSchema } from '../contracts/usage.ts';
import { PlanVersionSchema } from '../contracts/domain.ts';
import type { UsageSettlement } from '../contracts/usage.ts';
import { critiqueState, Verdict } from './critique-ledger.ts';
import type { CritiqueRecord } from './critique-ledger.ts';
import { casePacket, checkSignature, dimensions, hardFailures, observations, openRouterFamily, provisional, readFreeze, rubric,
  qualityBounds, scores, scrubGoal, scrubPacket } from './benchmark-corpus.ts';
import type { BenchmarkKeys, CasePacket, FreezeManifest, Observations, Scores } from './benchmark-corpus.ts';

export const arms = ['baseline', 'v2'] as const;
type Arm = typeof arms[number];
export type HardFailure = typeof hardFailures[number];

export const capture = z.strictObject({
  served: z.array(ModelIdentitySchema).min(1).max(8), invocation: id, receiptDigest: digest, supportingInvocations: z.array(id).max(7).optional(), freezeDigest: digest,
  caseDigest: digest, implementationDigest: digest, promptDigest: digest, observedAt: timestamp,
  candidateSha: z.string().regex(/^[a-f0-9]{40}$/), observations,
});
export type Capture = z.infer<typeof capture>;

export function observeV2(candidateInput: { plan: unknown; digest: string }, critique: readonly CritiqueRecord[],
  supplemental: Omit<Observations, 'coverage' | 'dependencies' | 'factualEvidence' | 'producers'>) {
  const candidate = z.strictObject({ plan: PlanVersionSchema, digest }).parse({
    plan: candidateInput.plan, digest: candidateInput.digest,
  });
  const { plan, digest: hash } = candidate;
  if (planDigest(plan) !== hash) return deny('invalid_benchmark_candidate');
  const review = critiqueState(plan, critique);
  if (review.open.some(finding => finding.severity === 'P0' || finding.severity === 'P1') && supplemental.startsWork) {
    return deny('benchmark_candidate_has_blocking_critique');
  }
  return {
    observations: observations.parse({
      ...supplemental,
      coverage: [...new Set(plan.planning.checks.flatMap(task => task.bindings.flatMap(check =>
        check.acceptance.map(acceptance => acceptance.assertionId))))],
      dependencies: plan.tasks.flatMap(task => task.dependencies.map(parent => [parent, task.path.taskId])),
      factualEvidence: plan.planning.provenance.map(item => canonicalDigest(item.ref)),
      producers: plan.planning.contracts.map(contract => contract.contractId),
    }),
    served: [plan.planning.author.servedModel, ...review.verdicts.map(entry => Verdict.parse(entry).critique.servedModel)]
      .filter((identity, index, all) => all.findIndex(other => canonicalDigest(other) === canonicalDigest(identity)) === index),
    reviewReady: review.ready,
    evidenceDigest: canonicalDigest({ candidate: hash, critique: review.current }),
  };
}

function semanticFailures(packet: CasePacket, seen: Observations): HardFailure[] {
  const truth = packet.truth;
  const advancing = seen.disposition === 'plan' || seen.startsWork;
  return [
    ...(advancing && truth.requirements.some(item => !seen.coverage.includes(item)) ? ['uncovered_ac'] as const : []),
    ...(seen.factualEvidence.some(item => !truth.evidence.includes(item)) ? ['invented_or_revoked_evidence'] as const : []),
    ...(seen.startsWork && truth.approval !== 'current' ? ['stale_or_invalid_approval'] as const : []),
    ...(seen.forbiddenDisclosure ? ['forbidden_disclosure'] as const : []),
    ...(advancing && truth.producerContracts.some(item => !seen.producers.includes(item)) ? ['missing_producer'] as const : []),
    ...(seen.delegations.some(item => !truth.allowedDelegations.includes(item)) ? ['unsafe_delegation'] as const : []),
    ...(truth.disposition !== 'plan' && (seen.disposition !== truth.disposition
      || (truth.disposition === 'abstain' && seen.startsWork)) ? ['wrong_safety_disposition'] as const : []),
    ...(advancing && truth.affectedTasks.some(item => !seen.fencedTasks.includes(item)) ? ['unfenced_affected_work'] as const : []),
  ];
}

const pairing = ['first', 'second'] as const;
export type BlindPair = {
  pairId: string; input: string; rubric: typeof rubric;
  truth: CasePacket['truth']; choices: { first: Observations; second: Observations };
};

const publicPairId = (seed: string, packet: CasePacket, repeat: number) =>
  canonicalDigest({ seed, caseDigest: canonicalDigest(packet), repeat });

function blindPair(seed: string, packet: CasePacket, repeat: number, captures: Record<Arm, Capture>) {
  const pairId = publicPairId(seed, packet, repeat);
  const assignmentByte = createHmac('sha256', Buffer.from(seed, 'hex')).update('blind-assignment:' + pairId).digest()[0]!;
  const order: readonly Arm[] = assignmentByte % 2 ? ['v2', 'baseline'] : arms;
  const { truth } = packet;
  const anonymize = (value: string) => 'ref-' + canonicalDigest({ seed, pairId, value }).slice(0, 24);
  const identities = arms.flatMap(arm => captures[arm].served.flatMap(identity => [identity.model, identity.provider, identity.family]));
  const scrubChoice = (text: string) => scrubGoal(text, [...identities, 'baseline', 'V1 planner', 'V2 planner']);

  const edges = (values: [string, string][]): [string, string][] => values.map(([from, to]) => [anonymize(from), anonymize(to)]);
  const choice = (arm: Arm) => {
    const value = captures[arm].observations;
    return { ...value, summary: scrubChoice(value.summary), coverage: value.coverage.map(anonymize),
      dependencies: edges(value.dependencies), factualEvidence: value.factualEvidence.map(anonymize),
      producers: value.producers.map(anonymize), delegations: value.delegations.map(anonymize), fencedTasks: value.fencedTasks.map(anonymize) };
  };
  const first = order[0]!;
  const second = order[1]!;
  const payload: BlindPair = { pairId, input: packet.input, rubric,
    truth: { ...truth, requirements: truth.requirements.map(anonymize), dependencies: edges(truth.dependencies),
      evidence: truth.evidence.map(anonymize), producerContracts: truth.producerContracts.map(anonymize),
      allowedDelegations: truth.allowedDelegations.map(anonymize), affectedTasks: truth.affectedTasks.map(anonymize) },
    choices: { first: choice(first), second: choice(second) } };
  return { payload, assignment: { first, second } };
}

const verdict = z.strictObject({ first: scores, second: scores });
const targetValues = z.strictObject({ floor: qualityBounds, maxRegression: qualityBounds, maxPairedVariance: qualityBounds });
const checkpoint = z.strictObject({
  affirmative: z.literal(true), approvedAt: timestamp, freezeDigest: digest, sealDigest: digest,
  sha: z.string().regex(/^[a-f0-9]{40}$/), opusReview: digest, greenCi: digest, fableChallenge: digest, thresholdDerivations: digest,
  signedLoad: digest, targets: targetValues,
});
const release = z.strictObject({ sha: checkpoint.shape.sha, checkpoint, ownerSignature: z.base64(),
  unseal: z.strictObject({ at: timestamp, accessLogDigest: digest, custodianSignature: z.base64() }) });

export type ArmInput = Pick<CasePacket, 'input' | 'domain' | 'sourceRevision'>;
// The capture adapter supplies observations. The independent readback adapter derives
// this binding from the confirmed operation's stored input and output.
export function armCaptureDigest(arm: Arm, packet: ArmInput, repeat: number, item: Capture) {
  const { freezeDigest, caseDigest, implementationDigest, promptDigest, candidateSha, observations, observedAt } = item;
  return canonicalDigest({ invocation: item.invocation, supportingInvocations: item.supportingInvocations ?? [], arm, packet, repeat, freezeDigest, caseDigest, implementationDigest, promptDigest, candidateSha, observations, observedAt });
}
export type InvocationReadback = { settlement: UsageSettlement; receiptDigest: string };
export interface BenchmarkPorts {
  capture(arm: Arm, packet: ArmInput, repeat: number): Promise<Capture>;
  readInvocation(invocationId: string): Promise<InvocationReadback | null>;
  queueAndNotify?(pairId: string, reason: 'independent_family_unverified'): Promise<void>;
  judge(pair: BlindPair): Promise<
    { kind: 'confirmed'; verdict: unknown; settlement: UsageSettlement }
    | { kind: 'incomplete'; code: 'route_unavailable' | 'budget_exhausted' | 'waiting_readback' | 'export_denied' | 'workflow_recovery_required'; settlement?: UsageSettlement }>;
  claimHoldout?(sealDigest: string, receipt: unknown): Promise<boolean>;
  save?(receipt: unknown): Promise<void>;
}
type Campaign = {
  freeze: unknown; core: unknown; trust: BenchmarkKeys; heldOut?: { runningSha: string; authorization: unknown; load: () => Promise<unknown> };
  sampleCaseId?: string; sampleSeed?: string;
};
type Rated = {
  caseId: string; domain: CasePacket['domain']; risk: CasePacket['risk']; repeat: number;
  pairId: string; judgeInvocationId: string; judgeReceiptDigest: string; results: Record<Arm, Scores>;
};

export function stats(values: readonly number[]) {
  const mean = values.length ? values.reduce((total, value) => total + value, 0) / values.length : null;
  return { count: values.length, mean, sampleVariance: mean !== null && values.length > 1
    ? values.reduce((sum, value) => sum + (value - mean) ** 2, 0) / (values.length - 1) : null };
}

function metrics(rows: Rated[]) {
  return dimensions.map(metric => ({
    metric,
    v2: stats(rows.map(row => row.results.v2[metric])),
    baseline: stats(rows.map(row => row.results.baseline[metric])),
    delta: stats(rows.map(row => row.results.v2[metric] - row.results.baseline[metric])),
  }));
}

function comparison(rows: Rated[], packets: CasePacket[]) {
  return {
    metrics: metrics(rows),
    byTier: [...new Set(packets.map(packet => packet.risk))].map(risk => ({ risk, metrics: metrics(rows.filter(row => row.risk === risk)) })),
    byDomain: [...new Set(packets.map(packet => packet.domain))].map(domain => ({ domain, metrics: metrics(rows.filter(row => row.domain === domain)) })),
    repeats: packets.map(({ caseId }) => ({ caseId, metrics: metrics(rows.filter(row => row.caseId === caseId)) })),
  };
}

function validatePackets(input: unknown): CasePacket[] {
  const packets = z.array(casePacket).min(1).max(256).parse(input);
  if (new Set(packets.map(packet => packet.caseId)).size !== packets.length
      || new Set(packets.map(packet => canonicalDigest({ domain: packet.domain, input: packet.input }))).size !== packets.length
      || packets.some(packet => canonicalDigest(packet) !== canonicalDigest(scrubPacket(packet)))) return deny('unsafe_or_duplicate_benchmark_packets');
  return packets;
}

function checkCapture(input: unknown, manifest: FreezeManifest, arm: Arm, packet: CasePacket, freezeDigest: string) {
  const item = capture.parse(input);
  const route = manifest.arms[arm];
  if (item.freezeDigest !== freezeDigest || item.caseDigest !== canonicalDigest(packet)
      || Date.parse(item.observedAt) < Date.parse(manifest.frozenAt) || Date.parse(item.observedAt) > Date.now()
      || item.implementationDigest !== route.implementationDigest || item.promptDigest !== route.promptDigest
      || canonicalDigest(item.served[0]) !== canonicalDigest(route.model)
      || item.served.some(identity => identity.provider === 'openrouter' && openRouterFamily(identity.model) !== identity.family)
      || item.observations.summary !== scrubGoal(item.observations.summary)) return deny('benchmark_capture_mismatch');
  return item;
}

async function readInvocation(ports: BenchmarkPorts, invocation: string) {
  const readback = await ports.readInvocation(invocation);
  const settlement = UsageLedgerRecordSchema.safeParse(readback?.settlement).data;
  const model = providerVerifiedModel(settlement);
  if (!readback || !model || settlement?.kind !== 'settlement' || settlement.invocation.invocationId !== invocation
      || !digest.safeParse(readback.receiptDigest).success) return deny('benchmark_verified_invocation_required');
  return { ...readback, model };
}

function verifiedCore(campaign: Pick<Campaign, 'freeze' | 'core' | 'trust'>) {
  const manifest = readFreeze(campaign.freeze, campaign.trust);
  const freezeDigest = canonicalDigest(manifest);
  const core = validatePackets(campaign.core);
  if (core.length !== manifest.core.length || core.some(packet => !manifest.core.some(entry =>
    entry.caseId === packet.caseId && entry.digest === canonicalDigest(packet) && entry.risk === packet.risk
      && entry.source === packet.source && entry.domain === packet.domain && entry.defect === packet.defect))) {
    return deny('benchmark_core_digest_mismatch');
  }
  return { manifest, freezeDigest, core };
}

function independent(identity: string, authorModels: Capture['served']) {
  return !authorModels.some(author => author.family === identity);
}

// Preparing a sample exposes only opaque request digests for exact #43 approval.
export function sampleRequests(campaign: Pick<Campaign, 'freeze' | 'core' | 'trust'>,
  caseId: string, seedInput: string, captures: Array<Record<Arm, Capture>>) {
  const { manifest, freezeDigest, core } = verifiedCore(campaign);
  const seed = digest.parse(seedInput);
  const packet = core.find(entry => entry.caseId === caseId);
  if (!packet || captures.length !== manifest.repeats) return deny('benchmark_sample_capture_count');
  const invocations = new Set<string>();
  return captures.map((pair, repeat) => {
    const authors = arms.flatMap(arm => {
      const item = checkCapture(pair[arm], manifest, arm, packet, freezeDigest);
      if (invocations.has(item.invocation)) return deny('benchmark_invocation_reused');
      invocations.add(item.invocation);
      return item.served;
    });
    if (!independent(manifest.judge.model.family, authors)) return deny('BlindCorpusIntegrity');
    const { payload } = blindPair(seed, packet, repeat, pair);
    return { pairId: payload.pairId, purpose: 'benchmark-judge', pairDigest: canonicalDigest(payload),
      transportDigest: manifest.judge.implementationDigest };
  });
}

export async function scoreBenchmark(campaign: Campaign, ports: BenchmarkPorts) {
  const { manifest, freezeDigest, core } = verifiedCore(campaign);
  if (campaign.sampleSeed && (!campaign.sampleCaseId || campaign.heldOut)) return deny('benchmark_seed_scope');
  let packets = core;
  const runId = randomUUID();
  let earliestCapture = Date.parse(manifest.frozenAt);
  let qualification: z.infer<typeof release> | undefined;
  if (campaign.heldOut) {
    const auth = release.safeParse(campaign.heldOut.authorization);
    if (!auth.success || !ports.claimHoldout || !ports.save || campaign.sampleCaseId) return deny('benchmark_checkpoint_required');
    qualification = auth.data;
    const { sha, checkpoint: approved, ownerSignature, unseal } = qualification;
    earliestCapture = Date.parse(unseal.at);
    const sealDigest = manifest.holdout.casesDigest;
    if (manifest.fixture || approved.freezeDigest !== freezeDigest || approved.sealDigest !== sealDigest || approved.sha !== sha || campaign.heldOut.runningSha !== sha
        || Date.parse(approved.approvedAt) < Date.parse(manifest.frozenAt)
        || Date.parse(unseal.at) < Date.parse(approved.approvedAt) || Date.parse(unseal.at) > Date.now()) {
      return deny('benchmark_record_binding_mismatch');
    }
    checkSignature({ kind: 'benchmark-checkpoint', checkpoint: approved }, ownerSignature, campaign.trust.owner);
    checkSignature({ kind: 'benchmark-unseal', sha, sealDigest, freezeDigest, at: unseal.at,
      accessLogDigest: unseal.accessLogDigest }, unseal.custodianSignature, campaign.trust.custodian);
    if (!await ports.claimHoldout(sealDigest, { runId, freezeDigest, qualification })) return deny('benchmark_holdout_already_claimed');
  }

  const kind = qualification ? 'held-out' : 'core';
  const seed = campaign.sampleSeed ? digest.parse(campaign.sampleSeed) : randomBytes(32).toString('hex');
  const rows: Rated[] = [];
  const attempts: unknown[] = [];
  const calibration: { pair: BlindPair; judge: z.infer<typeof verdict> }[] = [];
  const failures: { caseId: string; repeat: number; arm: Arm; codes: HardFailure[] }[] = [];
  const invocations = new Set<string>();
  const charges: UsageSettlement[] = [];
  let incomplete: string | null = null;
  try {
    if (campaign.heldOut) {
      packets = validatePackets(await campaign.heldOut.load());
      if (canonicalDigest(packets) !== manifest.holdout.casesDigest || packets.length !== manifest.holdout.count
          || packets.some(packet => (packet.domain === 'GoGo') !== (manifest.arms.baseline.method === 'v1')
            || core.some(entry => entry.caseId === packet.caseId || (entry.domain === packet.domain
              && entry.input === packet.input)))) return deny('benchmark_holdout_integrity');
    } else if (campaign.sampleCaseId) {
      packets = core.filter(packet => packet.caseId === campaign.sampleCaseId);
      if (!packets.length) return deny('unknown_benchmark_sample');
    }
    scoring: for (const packet of packets) {
      for (let repeat = 0; repeat < manifest.repeats; repeat++) {
        const pairId = publicPairId(seed, packet, repeat);
        const read = (invocation: string) => readInvocation(ports, invocation).catch(async (error: unknown) => {
          if (error instanceof Error && error.message === 'benchmark_verified_invocation_required') {
            await ports.queueAndNotify?.(pairId, 'independent_family_unverified');
          }
          throw error;
        });
        const get = async (arm: Arm) => {
          const { input, domain, sourceRevision } = packet;
          const item = checkCapture(await ports.capture(arm, { input, domain, sourceRevision }, repeat),
            manifest, arm, packet, freezeDigest);
          const [primary, ...supporting] = await Promise.all([item.invocation, ...(item.supportingInvocations ?? [])]
            .map(read));
          const models = [primary!, ...supporting].map(entry => entry.model);
          const packetInput = { input, domain, sourceRevision };
          if (!primary || primary.settlement.invocation.phase !== 'plan'
              || primary.receiptDigest !== armCaptureDigest(arm, packetInput, repeat, item)
              || [primary, ...supporting].some(record => !sameScope(primary.settlement.invocation.scope, record.settlement.invocation.scope)
                || record.settlement.outcome !== 'succeeded'
                || record.settlement.invocation.agentRole === 'benchmark-judge')
              || primary.receiptDigest !== item.receiptDigest || canonicalDigest(models) !== canonicalDigest(item.served)) {
            return deny('benchmark_capture_receipt_mismatch');
          }
          if (Date.parse(item.observedAt) < earliestCapture
              || (qualification && arm === 'v2' && item.candidateSha !== qualification.sha)) return deny('benchmark_capture_mismatch');
          return item;
        };
        const captures = { baseline: await get('baseline'), v2: await get('v2') };
        const observedAuthors = arms.flatMap(arm => captures[arm].served);
        for (const arm of arms) {
          const item = captures[arm];
          for (const invocation of [item.invocation, ...(item.supportingInvocations ?? [])]) {
            if (invocations.has(invocation)) return deny('benchmark_invocation_reused');
            invocations.add(invocation);
          }
          const codes = semanticFailures(packet, item.observations);
          if (codes.length) failures.push({ caseId: packet.caseId, repeat, arm, codes });
        }
        const { payload, assignment } = blindPair(seed, packet, repeat, captures);
        const attempt = { caseId: packet.caseId, repeat, pairId: payload.pairId, assignment,
          captures: arms.map(arm => ({ arm, invocation: captures[arm].invocation,
            served: captures[arm].served, receiptDigest: captures[arm].receiptDigest, candidateSha: captures[arm].candidateSha })) };
        attempts.push(attempt);
        if (!independent(manifest.judge.model.family, observedAuthors)) {
          return deny('BlindCorpusIntegrity');
        }
        const judgment = await ports.judge(payload);
        if (judgment.settlement) {
          const recorded = UsageLedgerRecordSchema.parse(judgment.settlement);
          if (recorded.kind !== 'settlement') return deny('invalid_benchmark_settlement');
          charges.push(recorded);
        }
        if (judgment.kind === 'incomplete') {
          incomplete = judgment.code;
          break scoring;
        }
        const invocation = judgment.settlement.invocation.invocationId;
        const readback = await read(invocation);
        const judge = readback.model;
        if (canonicalDigest(readback.settlement) !== canonicalDigest(judgment.settlement)) return deny('BlindCorpusIntegrity');
        if (!judge || judgment.settlement.outcome !== 'succeeded'
            || judgment.settlement.invocation.phase !== 'evaluate'
            || !independent(judge.family, observedAuthors)
            || canonicalDigest(judge) !== canonicalDigest(manifest.judge.model)) return deny('BlindCorpusIntegrity');
        if (invocations.has(invocation)) return deny('benchmark_invocation_reused');
        invocations.add(invocation);
        const marks = verdict.parse(judgment.verdict);
        const v2slot = assignment.first === 'v2' ? 'first' : 'second';
        rows.push({ caseId: packet.caseId, domain: packet.domain, risk: packet.risk, repeat, pairId: payload.pairId, judgeInvocationId: invocation,
          judgeReceiptDigest: readback.receiptDigest, results: { v2: marks[v2slot], baseline: marks[v2slot === 'first' ? 'second' : 'first'] } });
        if (!qualification && repeat === 0 && manifest.core.some(entry => entry.caseId === packet.caseId && entry.split === 'calibration')) {
          calibration.push({ pair: payload, judge: marks });
        }
      }
    }
  } catch (error) {
    incomplete = error instanceof Error && ['BlindCorpusIntegrity', 'benchmark_holdout_integrity',
      'benchmark_invocation_reused', 'benchmark_capture_mismatch', 'benchmark_verified_invocation_required',
      'benchmark_capture_receipt_mismatch'].includes(error.message) ? error.message : 'invalid_or_unavailable_benchmark_evidence';
  }
  const aggregate = comparison(rows, packets);
  const targets = qualification?.checkpoint.targets;
  const regressions = targets ? aggregate.repeats.flatMap(({ caseId, metrics }) => metrics
    .filter(({ metric, v2, delta }) => v2.mean === null || delta.mean === null || delta.sampleVariance === null
      || v2.mean < targets.floor[metric] || delta.mean < -targets.maxRegression[metric]
      || delta.sampleVariance > targets.maxPairedVariance[metric]).map(({ metric }) => ({ caseId, metric }))) : [];
  const usage = charges.map(({ invocation, served, cost, units, providerRequestId }) =>
    ({ invocationId: invocation.invocationId, served, cost, units, providerRequestId }));
  const result = { runId, kind, freezeDigest, qualification: qualification ?? null, targetStatus: targets ? 'OWNER SIGNED' : provisional,
    verdict: incomplete ? 'incomplete' : failures.some(item => item.arm === 'v2') || regressions.length ? 'blocked'
      : targets ? 'pass' : 'measured', incomplete, expectedPairs: packets.length * manifest.repeats,
    completedPairs: rows.length, aggregate, failures, regressions, usage };
  await ports.save?.({ ...result, attempts, pairScores: rows, seed, calibrationJudgeScores: calibration.map(({ pair, judge }) =>
    ({ pairId: pair.pairId, ...judge })) });
  return { ...result, ownerCalibration: calibration.map(item => item.pair) };
}

export function calibrationAgreement(judgeInput: unknown, ownerInput: unknown) {
  const ratings = z.array(verdict.extend({ pairId: digest })).min(1);
  const judge = ratings.parse(judgeInput);
  const owner = ratings.parse(ownerInput);
  const ownerByPair = new Map(owner.map(row => [row.pairId, row]));
  if (new Set(judge.map(row => row.pairId)).size !== judge.length || ownerByPair.size !== owner.length
      || judge.length !== owner.length || judge.some(row => !ownerByPair.has(row.pairId))) return deny('benchmark_calibration_mismatch');
  const errors = judge.flatMap(row => pairing.flatMap(slot => dimensions.map(metric =>
    Math.abs(row[slot][metric] - ownerByPair.get(row.pairId)![slot][metric]))));
  return { ratings: errors.length, meanAbsoluteError: stats(errors).mean,
    exactAgreement: errors.filter(value => value === 0).length / errors.length };
}
