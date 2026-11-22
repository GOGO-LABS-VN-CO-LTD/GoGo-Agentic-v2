import { readdirSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { repoRoot, runCheck } from './inputs.ts';

// The production emit (tsconfig.build.json) contains application code only. No test entry, test
// fixture or tool may ship in it, since a test entry can call the execution mechanism.
export const productionOut = 'dist/production';

export function artifactViolations(paths: readonly string[]): string[] {
  if (!paths.length) return ['production build emitted nothing'];
  return paths.filter(path => !path.startsWith('src/') || /(?:^|\/)(?:test|tools)\//.test(path))
    .map(path => `non-production artifact: ${path}`);
}

function list(root: string, dir: string): string[] {
  return readdirSync(join(root, dir), { withFileTypes: true }).flatMap(entry => entry.isDirectory()
    ? list(root, join(dir, entry.name)) : [relative(root, join(root, dir, entry.name)).split(sep).join('/')]);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCheck(() => {
    const root = join(repoRoot(), productionOut);
    const failures = artifactViolations(list(root, '.').map(path => path.replace(/^\.\//, '')));
    if (failures.length) throw new Error(failures.join('\n'));
  });
}
