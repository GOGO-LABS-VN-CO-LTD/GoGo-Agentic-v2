import { githubTokenPattern, redactGithubTokens } from '../contracts/github.ts';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { AssumptionSchema, QuestionSchema } from '../contracts/domain.ts';
import type { Question } from '../contracts/domain.ts';
import { EvidenceRefSchema, id, revision, SubjectSchema, text } from '../contracts/scope.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { GoalPath, Subject } from '../contracts/scope.ts';
import type { Collected, ContextCollector } from './collection.ts';
import { EvidenceFailure, provenanceManifest, ScopedEvidence } from './collection.ts';

export const MaterialUnknown = z.strictObject({ kind: z.literal('material_unknown'), statement: text, validationMethod: text });
const Fact = z.strictObject({ kind: z.literal('verified_fact'), statement: text, citation: EvidenceRefSchema });
export const Claims = z.array(z.discriminatedUnion('kind', [
  Fact.extend({ start: revision, end: revision }), AssumptionSchema, MaterialUnknown,
])).max(32);
export const ProposedClaims = z.array(z.discriminatedUnion('kind', [
  // Older prompts may elicit offsets alongside the quote. Only the server assigns the stored range.
  Fact.extend({ quote: text, start: z.int().optional(), end: z.int().optional() }), AssumptionSchema, MaterialUnknown,
])).max(32);
const decode = (bytes: Uint8Array) => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
const parseBytes = (item: Collected): unknown => JSON.parse(decode(item.bytes));

export function verifyClaims(raw: unknown, evidence: readonly Collected[]): z.infer<typeof Claims> {
  const claims = ProposedClaims.parse(raw);
  const sources = new Map(evidence.map(item => [canonicalDigest(item.ref), item]));
  if (sources.size !== evidence.length) throw new Error('ambiguous_reasoning_evidence');
  return claims.map(claim => {
    if (claim.kind !== 'verified_fact') return claim;
    const { kind, statement, citation, quote } = claim;
    const source = sources.get(canonicalDigest(citation));
    if (!source || statement !== quote || containsSecret(statement)) throw new Error('unverified_context_fact');
    const needle = Buffer.from(quote, 'utf8');
    // Encoding replaces lone surrogates. Reject them to preserve exact text equality.
    if (needle.toString('utf8') !== quote) throw new Error('unverified_context_fact');
    const { bytes } = source;
    const start = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).indexOf(needle);
    if (start < 0 || overlapsSecret(bytes, start, quote.length)) throw new Error('unverified_context_fact');
    return { kind, statement, citation, start, end: start + needle.length };
  });
}

const AcId = z.string().min(1).max(180);
const Register = z.object({ issues: z.array(z.object({ checkboxes: z.array(z.object({
  assertions: z.array(z.object({ id: AcId })),
})) })) });
const Contract = z.strictObject({
  contractId: id, version: id, role: z.enum(['producer', 'consumer']),
});
export const ContextRequirements = z.strictObject({
  acceptance: z.array(AcId).max(128),
  contracts: z.array(z.strictObject({ contractId: id, producer: id, consumers: z.array(id).min(1).max(16) })).max(32),
});
export type ContextRequirements = z.infer<typeof ContextRequirements>;

export function contractEvidence(evidence: readonly Collected[]) {
  return evidence.filter(item => item.provenance.origin.kind === 'contract').map(item => ({
    ...Contract.parse(parseBytes(item)),
    repositoryId: 'repositoryId' in item.provenance.origin ? item.provenance.origin.repositoryId : undefined,
    ref: item.ref,
  }));
}

export function acceptanceEvidence(evidence: readonly Collected[]) {
  return evidence.filter(item => item.provenance.origin.kind === 'acceptance').flatMap(item =>
    Register.parse(parseBytes(item)).issues.flatMap(issue => issue.checkboxes.flatMap(box =>
      box.assertions.map(({ id }) => ({ assertionId: id, ref: item.ref })))));
}

export function contextUnknowns(evidence: readonly Collected[], raw: ContextRequirements) {
  const requirements = ContextRequirements.parse(raw);
  const acceptance = new Set(acceptanceEvidence(evidence).map(item => item.assertionId));
  const contracts = contractEvidence(evidence);
  const unknowns: z.infer<typeof MaterialUnknown>[] = [];
  for (const assertion of requirements.acceptance) {
    if (!acceptance.has(assertion)) unknowns.push({ kind: 'material_unknown', statement: `Missing AC ${assertion}`,
      validationMethod: 'Collect the applicable acceptance register at its approved revision.' });
  }
  for (const { contractId, producer, consumers } of requirements.contracts) {
    const relevant = contracts.filter(contract => contract.contractId === contractId);
    const owner = relevant.filter(contract => contract.role === 'producer' && contract.repositoryId === producer);
    if (owner.length !== 1 || consumers.some(repositoryId =>
      relevant.filter(contract => contract.role === 'consumer' && contract.repositoryId === repositoryId).length !== 1)
      || new Set(relevant.map(contract => contract.version)).size !== 1) {
      unknowns.push({ kind: 'material_unknown', statement: `Unresolved producer/consumer contract ${contractId}`,
        validationMethod: 'Recollect producer and consumer version evidence from their bound repositories.' });
    }
  }
  return unknowns;
}

// V1 goal-planner.validatePlannerQuestion feeds OwnerPromptStore.create.
const invalidPlannerText = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}<>`]|https?:|@[\w_]+|\/goal-|(?:^|\s)(?:sudo|curl|bash|sh)\s/iu;
const assignedSecret = /(?:password|secret|token|api[_-]?key)\s*[:=]\s*(\S+)/gi;
const otherSecretPatterns = [
  /(?:sk-or-v1-|sk-ant-|xox[baprs]-)[\w-]+/gi,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /\b\d{8,}:\w{20,}\b/g,
  assignedSecret,
];

const secretPatterns = [githubTokenPattern, ...otherSecretPatterns];

export function containsSecret(value: string) {
  return secretPatterns.some(pattern => value.search(pattern) !== -1);
}

export function containsReasoningSecret(fields: readonly string[], evidence: readonly Collected[]) {
  if (fields.some(containsSecret)) return true;
  for (const item of evidence) {
    for (const match of decode(item.bytes).matchAll(assignedSecret)) {
      if (fields.some(field => field.includes(match[1]!))) return true;
    }
  }
  return false;
}

function overlapsSecret(bytes: Uint8Array, byteStart: number, quoteLength: number) {
  const source = decode(bytes);
  // Convert the verified UTF-8 byte range to the UTF-16 indices used by RegExp.
  const start = decode(bytes.subarray(0, byteStart)).length;
  const end = start + quoteLength;
  return secretPatterns.some(pattern => {
    for (const match of source.matchAll(pattern)) {
      if (match.index >= end) break;
      if (match.index + match[0].length > start) return true;
    }
    return false;
  });
}

function redactSecrets(value: string) {
  return otherSecretPatterns.reduce((redacted, pattern) => redacted.replace(pattern, '[REDACTED]'), redactGithubTokens(value, '[REDACTED]'));
}

function redactOutbound(value: string) {
  return redactSecrets(value)
    .replace(/\b(?:chat[_-]?id|user[_-]?id|owner[_-]?id|acl[_-]?id)\b["']?\s*[:=]\s*["']?[-\w]+/gi, '[REDACTED]')
    .replace(/\b\d{5,}\b/g, '[REDACTED]');
}

function acceptsV1Prompt(wording: string, options: readonly string[]) {
  if (wording.length > 700 || invalidPlannerText.test(wording)) return false;
  const plannerText = redactOutbound(wording).replace(/^(?:PM|BA|Claude)\s*:\s*/iu, '').trim();
  return plannerText.length >= 8 && plannerText.length <= 700 && options.length !== 1 && options.length <= 5
    && options.every(option => option.length <= 90);
}

// Regenerate an accepted prompt if reproducing the original would undo V1
// redaction or publish an injected command through the Owner channel.
const unsafeLink = /\b(?:[a-z][a-z\d+.-]*:\/\/|ftp:|mailto:|www\.|t\.me\/)/iu;
const shell = /(?:\$\(|\$\{|&&|\|\||\b(?:bash|zsh|sh|cmd|powershell)\s+-|\b(?:sudo|curl|wget|rm|chmod|chown|eval|exec|npx)\s+\S|\b(?:git|npm|pnpm|docker)\s+(?:-|add\b|build\b|checkout\b|clone\b|commit\b|exec\b|fetch\b|install\b|pull\b|push\b|reset\b|run\b|status\b)|\b(?:cat|cp|mv)\s+[~/.-])/iu;
function publishable(value: string) {
  return redactOutbound(value) === value && !invalidPlannerText.test(value) && !unsafeLink.test(value) && !shell.test(value);
}
export const SafeQuestion = QuestionSchema.safeExtend({
  options: z.array(z.strictObject({ optionId: id, wording: z.string().max(90) })).max(5),
}).refine(({ wording, options }) =>
  acceptsV1Prompt(wording, options.map(option => option.wording)) && publishable(wording)
  && options.every(option => publishable(option.wording)), 'unsafe_context_question');

const Decisions = z.strictObject({ decisionIds: z.array(id).max(1024) });
export const DecisionNeed = z.strictObject({
  recipient: SubjectSchema, decisionId: id, search: z.array(ScopedEvidence).min(1).max(32),
  // The trusted product binding supplies one safe regeneration for this material input.
  regenerated: SafeQuestion,
});
export type DecisionNeed = z.infer<typeof DecisionNeed>;

export function resolveQuestion(raw: unknown, input: DecisionNeed, decisions: readonly Collected[]): Question | null {
  const need = DecisionNeed.parse(input);
  const original = AskFor.safeParse(raw);
  if (!original.success || original.data.questionId !== need.decisionId || need.regenerated.questionId !== need.decisionId) return null;
  const expected = new Set(need.search.map(item => canonicalDigest(item.ref)));
  if (expected.size !== decisions.length || decisions.some(item =>
    item.provenance.origin.kind !== 'decision' || !expected.delete(canonicalDigest(item.ref)))) return null;
  if (decisions.some(item => Decisions.parse(parseBytes(item)).decisionIds.includes(need.decisionId))) return null;
  const validated = SafeQuestion.safeParse(raw);
  return validated.success ? validated.data : need.regenerated;
}

const AskFor = z.object({ questionId: id });
const Candidate = z.looseObject({ kind: z.literal('question'), question: AskFor });

export async function authorizeClarification(raw: unknown, authority: {
  context: TenantContext; path: GoalPath; collector: ContextCollector; signal: AbortSignal;
  owner(): Promise<Subject>;
  decision(questionId: string): Promise<DecisionNeed | undefined>;
}) {
  const candidate = Candidate.safeParse(raw);
  if (!candidate.success) return null;
  const { context, path, collector, signal } = authority;
  signal.throwIfAborted();
  const need = DecisionNeed.safeParse(await authority.decision(candidate.data.question.questionId)
    .catch(() => { throw new EvidenceFailure('policy_unavailable'); }));
  if (!need.success) return null;
  const owner = await authority.owner().catch(() => { throw new EvidenceFailure('policy_unavailable'); });
  if (canonicalDigest(need.data.recipient) !== canonicalDigest(owner)) return null;
  const { recipient, search } = need.data;
  await collector.use(context, path, search, 'selection', signal, () => undefined);
  return collector.use(context, path, search, 'assembly', signal, decisions => {
    // The discriminator parse only identifies the decision. Validate the original question itself.
    const source = z.object({ question: z.unknown() }).parse(raw);
    const question = resolveQuestion(source.question, need.data, decisions);
    return question ? {
      question, reply: { ...candidate.data, question },
      binding: { recipient, search, manifestDigest: canonicalDigest(provenanceManifest(decisions)) },
    } : null;
  });
}
