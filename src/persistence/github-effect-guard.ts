import { z } from 'zod';
import type { ActionIntent, PlanVersion } from '../contracts/domain.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, id, sameTask } from '../contracts/scope.ts';

const heads = 'refs/heads/';
const pushArguments = z.strictObject({
  repositoryId: id,
  installationId: id,
  refspec: z.string().min(1).max(2048),
  expectedSha: z.string().regex(/^[0-9a-f]{40}$/),
  force: z.boolean().optional(),
});

function branchRef(ref: string): string | undefined {
  if (ref.startsWith('refs/') && !ref.startsWith(heads)) return undefined;
  const name = ref.startsWith(heads) ? ref.slice(heads.length) : ref;
  if (name.includes('..') || name.endsWith('.') || name.split('/').some(part =>
    !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(part) || part.endsWith('.lock'))) return undefined;
  return heads + name;
}

export function requireGitHubEffect(context: TenantContext, intent: ActionIntent, plan: PlanVersion,
  boundArgs: unknown, verifiedRevision: string): void {
  const { capability, tool } = intent.approvedAction;
  if (tool?.destination !== 'github' || capability.action !== 'push') return;

  requireContext(context, plan.path.scope, context.scopeEpoch);
  const task = plan.tasks.find(candidate => sameTask(candidate.path, intent.path));
  if (!task) return deny('github_repository_binding_unavailable');
  const bindings = plan.planning.repositories.filter(binding => binding.repositoryId === task.repositoryId);
  const [binding] = bindings;
  if (!binding || bindings.length !== 1) return deny('github_repository_binding_unavailable');

  const parsed = pushArguments.safeParse(boundArgs);
  if (!parsed.success) return deny('github_unsafe_push');
  const { repositoryId, installationId, refspec, expectedSha, force } = parsed.data;
  if (repositoryId !== binding.repositoryId) return deny('github_repository_mismatch');
  if (installationId !== binding.installationId) return deny('github_installation_mismatch');

  const [source, destination, ...extra] = refspec.split(':');
  const target = destination && branchRef(destination);
  if (force || expectedSha !== verifiedRevision || !source?.startsWith(heads) || !branchRef(source)
      || !target || extra.length) return deny('github_unsafe_push');
  if (target === heads + 'master') return deny('github_master_push_denied');
  // An unqualified destination can resolve to an existing remote ref outside refs/heads.
  if (!destination.startsWith(heads)) return deny('github_unsafe_push');
}
