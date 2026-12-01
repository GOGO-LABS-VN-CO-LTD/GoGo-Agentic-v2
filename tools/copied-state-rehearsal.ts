import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import {
  ImportedApprovalSchema, canonicalDigest, importDisposition, sha256, verifyImportedApproval,
} from '../src/contracts/digests.ts';
import { digest, id } from '../src/contracts/scope.ts';

const manifestSchema = z.strictObject({
  v1Commit: z.string().regex(/^[a-f0-9]{40}$/), snapshotSha256: digest,
  goals: z.array(z.strictObject({
    goalId: id, historical: ImportedApprovalSchema.nullable(), mapping: z.unknown().optional(),
  })),
});

export const copiedStateSchema = z.array(z.strictObject({
  goalId: id, admissionOpen: z.boolean(),
  binding: z.strictObject({
    legacyApprovalDigest: digest, actor: id, tenant: id, scope: z.string().min(1),
    revision: z.number().int().positive(), risk: z.enum(['low', 'medium', 'high']), policy: digest,
  }).nullable(),
}));

type Binding = NonNullable<z.infer<typeof copiedStateSchema>[number]['binding']>;

function currentEquivalence(binding: Binding) {
  return {
    version: 1, legacyApprovalDigest: binding.legacyApprovalDigest,
    actorDigest: canonicalDigest(binding.actor), tenantDigest: canonicalDigest(binding.tenant),
    scopeDigest: canonicalDigest(binding.scope), revisionDigest: canonicalDigest(binding.revision),
    riskDigest: canonicalDigest(binding.risk), policyDigest: canonicalDigest(binding.policy),
  };
}

export function reconcileCopiedState(manifestBytes: Uint8Array, pin: string, input: unknown) {
  const manifestSha256 = sha256(manifestBytes);
  if (manifestSha256 !== digest.parse(pin)) throw new Error('manifest_sha256_mismatch');
  const manifest = manifestSchema.parse(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(manifestBytes)));
  const copies = copiedStateSchema.parse(input);
  const counts = new Map<string, number>();
  for (const { goalId } of copies) counts.set(goalId, (counts.get(goalId) ?? 0) + 1);
  const expected = new Set(manifest.goals.map(goal => goal.goalId));
  if (expected.size !== manifest.goals.length) throw new Error('duplicate_manifest_goal');
  const missing = [...expected].filter(goalId => !counts.has(goalId)).sort();
  const duplicate = [...counts].filter(([, count]) => count > 1).map(([goalId]) => goalId).sort();
  const unexpected = [...counts.keys()].filter(goalId => !expected.has(goalId)).sort();
  const uniqueCopies = new Map(copies.filter(copy => counts.get(copy.goalId) === 1).map(copy => [copy.goalId, copy]));
  const goals = manifest.goals.map(({ goalId, historical, mapping }) => {
    const copy = uniqueCopies.get(goalId);
    const admissionOpen = copy?.admissionOpen ?? null;
    if (!historical) {
      return { goalId, disposition: copy?.binding ? 'unexpected_binding' : 'none', historical, admissionOpen };
    }
    let saved;
    try {
      saved = verifyImportedApproval(historical);
      const plan = z.object({ goalId: id }).parse(JSON.parse(Buffer.from(saved.planBytesBase64, 'base64').toString('utf8')));
      if (plan.goalId !== goalId) throw new Error('legacy_plan_goal_mismatch');
    } catch (error) {
      return { goalId, disposition: 'integrity_error', historical: null, admissionOpen,
        integrityError: error instanceof Error ? error.message : String(error) };
    }
    const current = copy?.binding ? currentEquivalence(copy.binding) : null;
    return { goalId, disposition: importDisposition(saved, mapping, current), historical: saved, admissionOpen };
  });
  const ok = !missing.length && !duplicate.length && !unexpected.length
    && goals.every(goal => goal.admissionOpen === false && (goal.disposition === 'eligible' || goal.disposition === 'none'));
  return { ok, v1Commit: manifest.v1Commit, snapshotSha256: manifest.snapshotSha256, manifestSha256,
    expectedCount: manifest.goals.length, copiedCount: copies.length, missing, duplicate, unexpected, goals };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const [manifestPath, pin, copyPath] = process.argv.slice(2);
    if (!manifestPath || !pin || !copyPath || process.argv.length !== 5) {
      throw new Error('usage: copied-state-rehearsal <manifest.json> <manifest-sha256> <copied.json>');
    }
    const result = reconcileCopiedState(readFileSync(manifestPath), pin, JSON.parse(readFileSync(copyPath, 'utf8')));
    process.stdout.write(JSON.stringify(result) + '\n');
    for (const goal of result.goals) {
      if (goal.integrityError) process.stderr.write(`${goal.goalId}: ${goal.integrityError}\n`);
    }
    process.exitCode = result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write((error instanceof Error ? error.message : String(error)) + '\n');
    process.exitCode = 1;
  }
}
