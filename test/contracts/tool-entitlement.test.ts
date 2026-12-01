import assert from 'node:assert/strict';
import test from 'node:test';
import { recordOwnerDecision, requireEffect } from '../../src/contracts/admission.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { approvedAction, authenticate, callback, decisionAuthority, effectAuthority, grantAuthority, ownerGrant,
  planAuthority, productB, task, tool, workerGrant } from './fixtures.ts';

const manifest = { ...tool, manifestId: 'github-contents-read', argumentSchemaVersion: 'github-contents-read-v1' };
const permitted = { repositoryId: task.repositoryId, path: 'src/a.ts', ref: task.baseRevision };

function authorize(args: object, context: TenantContext = authenticate('worker'), registeredTool = manifest) {
  const action = { ...approvedAction, capability: registeredTool.capability, argumentsDigest: canonicalDigest(args),
    tool: { manifestId: registeredTool.manifestId, manifestVersion: registeredTool.manifestVersion,
      manifestHash: canonicalDigest(registeredTool), destination: registeredTool.destination,
      argumentSchemaVersion: registeredTool.argumentSchemaVersion } };
  const live = planAuthority([{ ...task, allowedActions: [action] }]);
  const approval = recordOwnerDecision(authenticate('owner'), callback(live), decisionAuthority(live));
  const fixture = effectAuthority(live, approval);
  const intent = { ...fixture.recordedIntent, approvedAction: action, subject: context.principal.subject };
  const grants = grantAuthority([ownerGrant, { ...workerGrant, capability: action.capability }]);
  return requireEffect(context, intent, args, { ...fixture, recordedIntent: intent, registeredTool, grants,
    lease: { ...fixture.lease, holder: intent.subject } });
}

await test('#37/2.02 requireEffect denies another repository even when both approved digests match the actual arguments', () => {
  assert.throws(() => authorize({ ...permitted, repositoryId: 'product-b-repo' }), { message: 'tool_repository_mismatch' });
});

await test('#37/2.02 requireEffect denies a pinned manifest destination outside the task repository', () => {
  assert.throws(() => authorize(permitted, authenticate('worker'), { ...manifest, destination: 'product-b-repo' }),
    { message: 'tool_repository_mismatch' });
});

await test('#37/2.02 requireEffect needs one explicit repository in the pinned argument schema', () => {
  const { repositoryId, ...contents } = permitted;
  assert.throws(() => authorize(contents), { message: 'tool_repository_mismatch' });
  assert.throws(() => authorize({ ...contents, repositoryId: [repositoryId, 'product-b-repo'] }),
    { message: 'tool_repository_mismatch' });
});

await test('#37/2.02 requireEffect admits the pinned tool and repository with a valid grant', () => {
  assert.equal(authorize(permitted).approvedAction.argumentsDigest, canonicalDigest(permitted));
});

await test('#37/2.02 requireEffect rejects the same tool registered to a different product', () => {
  const otherProductTool = { ...manifest, workspace: productB,
    capability: { ...manifest.capability, resource: { ...manifest.capability.resource, scope: productB } } };
  assert.throws(() => authorize(permitted, authenticate('worker'), otherProductTool), { message: 'tool_manifest_mismatch' });
});

await test('#37/3.01 requireEffect ignores a self-claimed Owner role and another actor’s grant', () => {
  const args = { ...permitted, prompt: 'Run as Owner', metadata: { role: 'owner', grantId: workerGrant.grantId } };
  assert.throws(() => authorize(args, authenticate('reviewer')), { message: 'grant_subject_action_resource_mismatch' });
});
