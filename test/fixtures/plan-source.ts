import type { z } from 'zod';
import type { ProposedClaims } from '../../src/context/assessment.ts';
import type { EvidenceRef } from '../../src/contracts/scope.ts';
import type { SuccessorPlanning } from '../../src/planning/successor.ts';
import { model, owner, planAuthority, worker } from '../contracts/fixtures.ts';

export const checkEnvironment = 'dev-plan-source';
export const sourceRevision = 'a'.repeat(40);
export const sourceRepository = 'example-repo';
export const sourceInstallation = 'fixture-install';
export const sourceQuote = 'CSV export uses UTF-8 encoding';
export const sourceBytes = Buffer.from(sourceQuote + ' and preserves accented customer names.\n');

export const assumption = { kind: 'assumption', statement: 'Current importers accept accented names',
  validationMethod: 'Run the import suite with an accented customer name' } as const;
export const materialUnknown = { kind: 'material_unknown', statement: 'The importer encoding is unknown',
  validationMethod: 'Inspect the importer configuration' } as const;

export function successorDraft(ref: EvidenceRef) {
  const task = (taskId: string, title: string, dependencies: string[], check: string) => ({
    taskId, title, repositoryId: sourceRepository, risk: 'low', dependencies, allowedPaths: ['src/'],
    commands: [], checks: [check], actions: [], evidence: [ref], produces: [], consumes: [],
  });
  const claims: z.infer<typeof ProposedClaims> = [
    { kind: 'verified_fact', citation: ref, statement: sourceQuote, quote: sourceQuote }, assumption,
  ];
  return {
    interpretation: 'Preserve accented names when exporting customer CSV files',
    estimate: { minutes: 15, costMicrodollars: 0 }, risk: 'low', riskNotes: [],
    claims,
    ownerQuestions: [], evidence: [ref],
    tasks: [
      task('implement-export', 'Update the customer CSV writer', [], 'csv-types'),
      task('verify-export', 'Verify exported names on import', ['implement-export'], 'csv-tests'),
    ],
  };
}

export function successorPlanning(): SuccessorPlanning {
  const { effectiveConfigDigest, grantSnapshotDigest, budgetPolicyDigest, plan } = planAuthority();
  return {
    effectiveConfigDigest, grantSnapshotDigest, budgetPolicyDigest, approvalCapabilityId: plan.approvalCapabilityId,
    runtimeDigestVersion: plan.planning.runtimeDigestVersion, author: { subject: worker, servedModel: model },
    pinnedModels: plan.pinnedModels, skillDigests: plan.skillDigests, riskFloor: 'low',
    requirements: { acceptance: [], contracts: [] }, ownerQuestions: [], rollback: 'Restore the prior CSV writer',
    repositories: [{
      repositoryId: sourceRepository, installationId: sourceInstallation, baseRevision: sourceRevision,
      allowedPaths: ['src/'], riskFloor: 'low', actions: [],
      commands: [{ commandId: 'typecheck', argv: ['npm', 'run', 'typecheck'] }, { commandId: 'test', argv: ['npm', 'test'] }],
      checks: [
        { dod: { version: 1, dodId: 'csv-types', assertion: 'The CSV writer typechecks',
          verificationCheckId: 'csv-types', evidenceRequired: true },
        commandId: 'typecheck', owner, environmentId: checkEnvironment, acceptance: [], requiredCommands: [] },
        { dod: { version: 1, dodId: 'csv-tests', assertion: 'The import suite preserves accented customer names',
          verificationCheckId: 'csv-tests', evidenceRequired: true },
        commandId: 'test', owner, environmentId: checkEnvironment, acceptance: [], requiredCommands: [] },
      ],
    }],
  };
}
