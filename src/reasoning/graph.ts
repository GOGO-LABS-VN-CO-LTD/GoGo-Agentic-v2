import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import type { Question } from '../contracts/domain.ts';
import { Claims, containsReasoningSecret, MaterialUnknown, SafeQuestion, verifyClaims } from '../context/assessment.ts';
import type { Collected } from '../context/collection.ts';
import { deny, digest, EvidenceRefSchema, id, revision, SubjectSchema } from '../contracts/scope.ts';
import { Role } from './routes.ts';
import type { Role as ReasoningRole } from './routes.ts';

export const GRAPH_VERSION = 'reasoning-v1';
export const MAX_CORRECTIONS = 2;
const citations = z.array(EvidenceRefSchema).min(1).max(32);
function replySchema<T extends z.ZodType>(claims: T) {
  const proposal = { citations, summary: z.string().trim().min(1).max(3000), claims: claims.optional() };
  return z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('proposal'), ...proposal }),
    z.strictObject({ kind: z.literal('question'), citations, question: SafeQuestion }),
    z.strictObject({ kind: z.literal('objection'), ...proposal }),
    z.strictObject({ kind: z.literal('cleared'), ...proposal, objection: digest.nullable() }),
  ]);
}
export const Reply = replySchema(Claims);
export type Reply = z.infer<typeof Reply>;
export const Scratch = z.strictObject({
  corrections: z.int().min(0).max(MAX_CORRECTIONS),
  objection: digest.nullable(),
  // Candidate and critique are advisory artifacts. Only their immutable refs continue.
  preceding: EvidenceRefSchema.nullable(),
});
export type Scratch = z.infer<typeof Scratch>;
export const EMPTY_SCRATCH: Scratch = { corrections: 0, objection: null, preceding: null };

export const Outcome = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('complete'), reply: Reply, scratch: Scratch }),
  z.strictObject({ kind: z.literal('question'), reply: Reply, scratch: Scratch }),
  z.strictObject({ kind: z.literal('handoff'), reply: Reply, scratch: Scratch, next: Role, recipient: SubjectSchema, epoch: revision }),
  z.strictObject({ kind: z.literal('wait'), code: id, scratch: Scratch, unknowns: z.array(MaterialUnknown).max(160).optional() }),
]);
export type Outcome = z.infer<typeof Outcome>;
type Input = {
  role: ReasoningRole; allowed: readonly z.infer<typeof EvidenceRefSchema>[]; scratch: Scratch;
  evidence?: readonly Collected[]; question?: Question;
  epoch: number; recipient(role: ReasoningRole): z.infer<typeof SubjectSchema>;
};

export function evaluate(input: Input, raw: unknown): Outcome {
  const reply = replySchema(z.unknown().transform(claims => verifyClaims(claims, input.evidence ?? []))).parse(raw);
  const evidence = new Set(input.allowed.map(canonicalDigest));
  if (!reply.citations.every(ref => evidence.has(canonicalDigest(ref)))) return deny('unverified_reasoning_citation');
  const { role, scratch, epoch } = input;
  const fields = reply.kind === 'question'
    ? [reply.question.questionId, reply.question.wording, ...reply.question.options.flatMap(o => [o.optionId, o.wording])]
    : [reply.summary, ...(reply.claims ?? []).flatMap(claim => claim.kind === 'verified_fact'
      ? [claim.statement] : [claim.statement, claim.validationMethod])];
  if (containsReasoningSecret(fields, input.evidence ?? [])) return deny('secret_in_reasoning_output');
  if (reply.kind === 'question') {
    if (!input.question || canonicalDigest(input.question) !== canonicalDigest(reply.question)) return deny('unbound_context_question');
    return { kind: 'question', reply, scratch };
  }
  if (input.evidence && !reply.claims) return deny('unclassified_reasoning_output');
  if (reply.claims) {
    const cited = new Set(reply.citations.map(canonicalDigest));
    if (reply.claims.some(claim => claim.kind === 'verified_fact' && !cited.has(canonicalDigest(claim.citation)))) {
      return deny('unverified_reasoning_citation');
    }
    const unknowns = reply.claims.filter(claim => claim.kind === 'material_unknown');
    if (unknowns.length) return { kind: 'wait', code: 'context_material_unknown', scratch, unknowns };
  }
  const handoff = (next: ReasoningRole, updated = scratch): Outcome =>
    ({ kind: 'handoff', reply, scratch: updated, next, recipient: input.recipient(next), epoch });
  if (role === 'challenger') {
    if (reply.kind === 'cleared' && reply.objection === scratch.objection) {
      return handoff('synthesis', { ...scratch, objection: null });
    }
    if (reply.kind !== 'objection') return deny('invalid_challenger_disposition');
    const updated = { ...scratch, objection: canonicalDigest(reply), corrections: scratch.corrections + 1 };
    if (scratch.corrections === MAX_CORRECTIONS) {
      return { kind: 'wait', code: 'disagreement_limit', scratch: { ...scratch, objection: updated.objection } };
    }
    return handoff('investigator', updated);
  }
  if (reply.kind !== 'proposal') return deny('invalid_role_output');
  if (role === 'synthesis') {
    if (scratch.objection) return deny('unresolved_independent_objection');
    return { kind: 'complete', reply, scratch };
  }
  return handoff(role === 'supervisor' ? 'investigator' : 'challenger');
}

type GraphState = { outcome: Outcome | null };
type Node = (state: GraphState) => Promise<Partial<GraphState>>;
type Builder = {
  addNode(name: string, node: Node): Builder;
  addEdge(from: string, to: string): Builder;
  compile(): { invoke(state: GraphState, options: { recursionLimit: number; signal: AbortSignal }): Promise<unknown> };
};
// Keep the dependency out of the Temporal Workflow bundle. Check the runtime surface
// at worker initialization and validate the state at the graph boundary.
const langGraphPackage: string = '@langchain/langgraph';
type GraphRuntime = {
  Annotation: { <T>(): T; Root<T>(channels: T): unknown };
  StateGraph: new (channels: unknown) => Builder;
  START: string;
  END: string;
};
function hasGraph(value: unknown): value is GraphRuntime {
  return typeof value === 'object' && value !== null
    && 'StateGraph' in value && typeof value.StateGraph === 'function'
    && 'Annotation' in value && typeof value.Annotation === 'function'
    && 'Root' in value.Annotation && typeof value.Annotation.Root === 'function'
    && 'START' in value && typeof value.START === 'string' && 'END' in value && typeof value.END === 'string';
}

export async function loadGraph() {
  const graph: unknown = await import(langGraphPackage);
  if (!hasGraph(graph)) return deny('invalid_langgraph_runtime');
  return async (work: () => Promise<Outcome>, signal: AbortSignal): Promise<Outcome> => {
    const segment = new graph.StateGraph(graph.Annotation.Root({ outcome: graph.Annotation<Outcome | null>() }))
      .addNode('reason', async () => ({ outcome: await work() }))
      .addEdge(graph.START, 'reason').addEdge('reason', graph.END).compile();
    const result = await segment.invoke({ outcome: null }, { recursionLimit: 4, signal });
    return z.object({ outcome: Outcome }).parse(result).outcome;
  };
}
