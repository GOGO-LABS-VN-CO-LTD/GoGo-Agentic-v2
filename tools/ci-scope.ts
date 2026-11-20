import { execFileSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';

type Scope = { v2: boolean; integration: boolean };
type Tier = 'none' | 'v2' | 'all';

const MAX_FILES = 3_000;
// First match wins. Unknown paths run both checks.
const rules: ReadonlyArray<readonly [RegExp, Tier]> = [
  [/^\.github\/workflows\/|^tools\/ci-scope\.ts$/, 'all'],
  [/^(?:src|migrations|deploy|test\/(?:integration|persistence|temporal|launcher|fixtures))\//, 'all'],
  [/^(?:package(?:-lock)?\.json|\.nvmrc|\.dockerignore)$/, 'all'],
  [/(?:^|\/)(?:tsconfig[^/]*\.json|Dockerfile(?:\.[^/]+)?|[^/]+\.Dockerfile(?:\.dockerignore)?)$/i, 'all'],
  [/^tools\/(?:find-ci-receipt|reasoning-images)\.ts$/, 'all'],
  // The integration suites import the contract fixture and build the launcher stub image.
  [/^test\/(?:contracts\/fixtures\.ts|reasoning\/(?:codex-sample|stub-agent)\.ts)$/, 'all'],
  [/^(?:docs\/adr|dev)\//, 'none'],
  [/^README\.md$/, 'v2'],
  [/^[^/]*\.md$/, 'none'],
  // AC and parity checks consume offline documentation inputs.
  [/^docs\//, 'v2'],
  // Keep new test helpers on the fail-open path until their consumers are known.
  [/^test\/(?:guards\.test\.ts|(?:contracts|reasoning)\/.*\.test\.ts)$/, 'v2'],
  [/^eslint\.config\.ts$|^tools\/(?:check-[^/]+|inputs|lint)\.ts$/, 'v2'],
];

export function classify(paths: readonly string[]): Scope {
  if (paths.length === 0 || paths.length > MAX_FILES) return { v2: true, integration: true };

  let v2 = false;
  for (const path of paths) {
    const tier = rules.find(([pattern]) => pattern.test(path))?.[1] ?? 'all';
    if (tier === 'all') return { v2: true, integration: true };
    v2 ||= tier === 'v2';
  }
  return { v2, integration: false };
}

function changedPaths(base: string | undefined, head: string | undefined): string[] {
  const sha = /^[a-f0-9]{40}$/;
  if (!base || !head || !sha.test(base) || !sha.test(head)) {
    throw new Error('Expected the full PR base and head commit SHAs');
  }
  // Keep a rename as a deletion plus an addition so both paths count.
  const diff = execFileSync('git', [
    'diff', '--name-only', '-z', '--no-renames', '--no-ext-diff', '--ignore-submodules=none', `${base}...${head}`, '--',
  ], { env: { ...process.env, GIT_NO_LAZY_FETCH: '1' } });
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(diff).split('\0').slice(0, -1);
}

if (import.meta.main) {
  let scope: Scope;
  try {
    scope = classify(changedPaths(process.argv[2], process.argv[3]));
  } catch (error) {
    console.warn('CI scope could not be computed. Running all checks.', error);
    scope = { v2: true, integration: true };
  }

  const outputs = `v2=${scope.v2}\nintegration=${scope.integration}\n`;
  const { GITHUB_OUTPUT } = process.env;
  if (GITHUB_OUTPUT) appendFileSync(GITHUB_OUTPUT, outputs);
  else process.stdout.write(outputs);
}
