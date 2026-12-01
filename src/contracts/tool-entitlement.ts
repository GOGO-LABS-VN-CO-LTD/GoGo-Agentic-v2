import { z } from 'zod';
import type { ToolManifest } from './expansion.ts';
import { deny, id } from './scope.ts';

// This schema names one repository by its canonical ID at the argument root.
const githubContentsReadTarget = z.object({ repositoryId: id });

export function requireToolEntitlement(manifest: ToolManifest, repositoryId: string, actualArguments: unknown): void {
  if (manifest.argumentSchemaVersion !== 'github-contents-read-v1') return;
  const target = githubContentsReadTarget.safeParse(actualArguments).data;
  if (!target || target.repositoryId !== manifest.destination || target.repositoryId !== repositoryId) {
    deny('tool_repository_mismatch');
  }
}
