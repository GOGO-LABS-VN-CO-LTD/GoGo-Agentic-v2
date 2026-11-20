import { createHash } from 'node:crypto';
import { z } from 'zod';
import { ApprovalSchema, canonicalizationVersion, PlanVersionSchema, runtimeDigestVersion } from './domain.ts';
import type { Approval, PlanVersion } from './domain.ts';
import { deny, digest, EvidenceRefSchema, id, timestamp, version } from './scope.ts';

export function sha256(bytes: string | Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

type Json = z.infer<ReturnType<typeof z.json>>;
function canonicalJson(value: unknown, ancestors = new Set<object>()): Json {
  if (value === null || typeof value === 'string' || typeof value === 'boolean'
      || (typeof value === 'number' && Number.isFinite(value))) return value;
  if (typeof value !== 'object' || ancestors.has(value)) return deny('invalid_canonical_json');
  const prototype: unknown = Object.getPrototypeOf(value);
  if (!Array.isArray(value) && prototype !== Object.prototype && prototype !== null) return deny('invalid_canonical_json');
  ancestors.add(value);
  const result: Json = Array.isArray(value)
    ? Array.from(value, (item: unknown) => canonicalJson(item, ancestors))
    : Object.fromEntries(Object.keys(value).sort().map(key => [key, canonicalJson(Reflect.get(value, key), ancestors)]));
  ancestors.delete(value);
  return result;
}

export function canonicalize(version: unknown, value: unknown): string {
  canonicalizationVersion.parse(version);
  return JSON.stringify(canonicalJson(value));
}

export function canonicalDigest(value: unknown): string {
  return sha256(canonicalize(1, value));
}

export function planBytes(plan: PlanVersion): string {
  const parsed = PlanVersionSchema.parse(plan);
  return canonicalize(parsed.canonicalizationVersion, parsed);
}

export function planDigest(plan: PlanVersion): string {
  return sha256(planBytes(plan));
}

export function approvalDigest(approval: Approval): string {
  return canonicalDigest(ApprovalSchema.parse(approval));
}

const jsonObject = z.record(z.string(), z.json());
const LegacyManifestSchema = z.looseObject({
  runtimeDigestVersion: runtimeDigestVersion.optional(),
  runtimeContentDigest: digest, runtimeSource: z.string().regex(/^(ssm$|file:\/)/),
  repositories: jsonObject,
});

const operationalTopics = ['archive', 'capacity', 'dashboards', 'auto_delete', 'max_active_task_topics', 'supersede'];

export function legacyRuntimeDigest(runtime: unknown, algorithm: unknown, sourceDigest?: string): string {
  const selected = runtimeDigestVersion.parse(algorithm);
  const execution = canonicalJson(runtime);
  if (!execution || typeof execution !== 'object' || Array.isArray(execution)) return deny('invalid_runtime_object');
  if (selected === 1) return sourceDigest === undefined ? canonicalDigest(execution) : digest.parse(sourceDigest);
  const engine = execution.goal_engine;
  if (engine && typeof engine === 'object' && !Array.isArray(engine)) {
    const topics = engine.topics;
    if (topics && typeof topics === 'object' && !Array.isArray(topics)) {
      for (const key of operationalTopics) delete topics[key];
      if (!Object.keys(topics).length) delete engine.topics;
    }
    if (!Object.keys(engine).length) delete execution.goal_engine;
  }
  return canonicalDigest(execution);
}

const base64 = z.base64().min(4).max(16_777_216);
export const ImportedApprovalSchema = z.strictObject({
  version, canonicalizationVersion, runtimeDigestVersion, legacyApprovalDigest: digest,
  legacyActorId: id, decidedAt: timestamp, planBytesBase64: base64, manifestBytesBase64: base64,
  findingHistory: z.array(EvidenceRefSchema),
});
export type ImportedApproval = z.infer<typeof ImportedApprovalSchema>;

export function verifyImportedApproval(input: unknown): ImportedApproval {
  const saved = ImportedApprovalSchema.parse(input);
  const planBytes = Buffer.from(saved.planBytesBase64, 'base64');
  const manifestBytes = Buffer.from(saved.manifestBytesBase64, 'base64');
  const decoder = new TextDecoder('utf-8', { fatal: true });
  jsonObject.parse(JSON.parse(decoder.decode(planBytes)));
  const rawManifest: unknown = JSON.parse(decoder.decode(manifestBytes));
  const manifest = LegacyManifestSchema.parse(rawManifest);
  if ((manifest.runtimeDigestVersion ?? 1) !== saved.runtimeDigestVersion
      || canonicalDigest({ planDigest: sha256(planBytes), manifestDigest: canonicalDigest(rawManifest) })
        !== saved.legacyApprovalDigest) deny('legacy_digest_mismatch');
  return saved;
}

// The importer and current policy broker supply the mapped, independently verified fingerprints.
export const ApprovalEquivalenceSchema = z.strictObject({
  version, legacyApprovalDigest: digest, actorDigest: digest, tenantDigest: digest, scopeDigest: digest,
  revisionDigest: digest, riskDigest: digest, policyDigest: digest,
});
export type ApprovalEquivalence = z.infer<typeof ApprovalEquivalenceSchema>;
export function importDisposition(saved: unknown, provenMapping: unknown, current: unknown): 'eligible' | 'history_only' {
  const historical = verifyImportedApproval(saved);
  const mapped = ApprovalEquivalenceSchema.safeParse(provenMapping);
  const live = ApprovalEquivalenceSchema.safeParse(current);
  return mapped.success && live.success && mapped.data.legacyApprovalDigest === historical.legacyApprovalDigest
    && canonicalDigest(mapped.data) === canonicalDigest(live.data) ? 'eligible' : 'history_only';
}
