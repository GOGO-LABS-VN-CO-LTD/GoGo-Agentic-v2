import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import type { Finding, PlanVersion } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { digest, EvidenceRefSchema, id, sameSubject, SubjectSchema } from '../contracts/scope.ts';
import type { PlanPath } from '../contracts/scope.ts';
import type { ScopedEvidence } from '../context/collection.ts';
import type { CritiqueRecord, PostgresCritiqueLedger } from './critique-ledger.ts';

const commitSha = z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/);
const FixReadback = z.strictObject({ fixSha: commitSha, fixedBy: SubjectSchema.optional() });
const VerificationReadback = z.strictObject({
  ref: EvidenceRefSchema, findingId: id, dodDigest: digest,
  testedSha: commitSha, verifiedBy: SubjectSchema, result: z.enum(['pass', 'fail']),
});
const IssueReadback = z.strictObject({ findingId: id, decisionId: id, issueId: id, ref: EvidenceRefSchema });

type Lookup = { path: PlanPath; planDigest: string; findingId: string };
type Readback<T> = (context: TenantContext, lookup: Lookup & T, signal: AbortSignal) => Promise<unknown>;

/** Server-side adapters must enforce the scoped lookup and authenticate the revision, receipt and issue sources. */
export type FindingClosureSources = {
  readFix?: Readback<object>;
  readVerification?: Readback<{ source: ScopedEvidence }>;
  readIssue?: Readback<{ decisionId: string }>;
};
type Missing = 'evidence' | 'fixSha' | 'fixedBy' | 'verificationReceipt' | 'ownerDebtDecision' | 'issueReadback';
type Mismatch = 'receiptRef' | 'findingId' | 'dod' | 'verifier' | 'testedSha' | 'result' | 'ownerDebtDecision' | 'issueReadback';

export class FindingClosureReader {
  constructor(private readonly ledger: PostgresCritiqueLedger, private readonly sources: FindingClosureSources = {}) {}

  async read(context: TenantContext, plan: PlanVersion, findingId: string, signal: AbortSignal) {
    signal.throwIfAborted();
    const records = await this.ledger.read(context, plan);
    signal.throwIfAborted();
    const finding = records.flatMap(({ entry }) => entry.kind === 'verdict' ? entry.critique.findings : [])
      .find(item => item.findingId === findingId);
    return finding ? FindingClosureReader.readFromRecords(context, plan, finding, records, signal, this.sources) : null;
  }

  static async readFromRecords(context: TenantContext, plan: PlanVersion, finding: Finding,
    records: readonly CritiqueRecord[], signal: AbortSignal, sources: FindingClosureSources = {}) {
    signal.throwIfAborted();
    const { findingId } = finding;
    const missing: Missing[] = [];
    const mismatches: Mismatch[] = [];
    const result = { findingId, severity: finding.severity, dod: finding.dod, evidence: finding.evidence, missing, mismatches };
    if (!finding.evidence.length) missing.push('evidence');
    const lookup = { path: plan.path, planDigest: planDigest(plan), findingId };

    const decision = finding.severity === 'P2'
      ? records.find(({ entry }) => (entry.kind === 'owner_debt' || entry.kind === 'owner_fix') && entry.findingId === findingId)?.entry
      : undefined;
    if (finding.severity === 'P2' && !decision) {
      missing.push('ownerDebtDecision');
      return { ...result, state: 'open' as const };
    }
    if (decision?.kind === 'owner_debt') {
      const { decisionId } = decision;
      if (records.some(({ entry }) => entry.kind === 'owner_debt' && entry.decisionId === decisionId && entry.findingId !== findingId)) {
        mismatches.push('ownerDebtDecision');
        return { ...result, state: 'open' as const };
      }
      const issue = IssueReadback.safeParse(await sources.readIssue?.(context, { ...lookup, decisionId }, signal)).data;
      signal.throwIfAborted();
      if (!issue) missing.push('issueReadback');
      else if (issue.findingId !== findingId || issue.decisionId !== decisionId) mismatches.push('issueReadback');
      else return { ...result, state: 'debt_confirmed' as const, decisionId, issueReadback: issue };

      return { ...result, state: 'debt_pending' as const, decisionId };
    }
    const disposition = records.find(({ planDigest, entry }) => planDigest === lookup.planDigest
      && (entry.kind === 'verified' || entry.kind === 'owner_verified') && entry.findingId === findingId)?.entry;
    if (finding.severity === 'P3' && !disposition) return { ...result, state: 'open' as const };

    const fix = FixReadback.safeParse(await sources.readFix?.(context, lookup, signal)).data;
    signal.throwIfAborted();
    if (!fix) missing.push('fixSha', 'fixedBy');
    else if (!fix.fixedBy) missing.push('fixedBy');

    const verificationReceipt = disposition?.kind === 'verified' || disposition?.kind === 'owner_verified'
      ? VerificationReadback.safeParse(await sources.readVerification?.(context, { ...lookup, source: disposition.source }, signal)).data
      : undefined;
    signal.throwIfAborted();

    if (!verificationReceipt || (disposition?.kind !== 'verified' && disposition?.kind !== 'owner_verified')) {
      missing.push('verificationReceipt');
      return { ...result, state: 'open' as const, fixSha: fix?.fixSha };
    }

    if (canonicalDigest(verificationReceipt.ref) !== canonicalDigest(disposition.evidence)) mismatches.push('receiptRef');
    if (verificationReceipt.findingId !== findingId) mismatches.push('findingId');
    if (verificationReceipt.dodDigest !== canonicalDigest(finding.dod)) mismatches.push('dod');
    const verifierMatches = sameSubject(verificationReceipt.verifiedBy, disposition.actor);
    if (!verifierMatches
        || (fix?.fixedBy && (verificationReceipt.verifiedBy.actorId === fix.fixedBy.actorId
          || verificationReceipt.verifiedBy.principalId === fix.fixedBy.principalId))) mismatches.push('verifier');
    if (fix && verificationReceipt.testedSha !== fix.fixSha) mismatches.push('testedSha');
    if (verificationReceipt.result !== 'pass') mismatches.push('result');

    const { ref, testedSha, verifiedBy } = verificationReceipt;
    return {
      ...result, state: missing.length || mismatches.length ? 'open' as const : 'resolved' as const, fixSha: fix?.fixSha,
      ...(verifierMatches && !mismatches.some(value => value === 'receiptRef' || value === 'findingId' || value === 'dod')
        && { verificationReceipt: { ref, testedSha, verifiedBy, result: verificationReceipt.result } }),
    };
  }
}
