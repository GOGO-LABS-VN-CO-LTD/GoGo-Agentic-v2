import { isUtf8 } from 'node:buffer';
import { execFileSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { posix } from 'node:path';

type Scope = { v2: boolean; integration: boolean };
type Tier = 'none' | 'v2' | 'all';
type BlobSide = { mode: string; oid: string };

const MAX_FILES = 3_000;
const offlineGitEnv = { ...process.env, GIT_NO_LAZY_FETCH: '1' };
// First match wins. Unknown paths run both checks.
const rules: ReadonlyArray<readonly [RegExp, Tier]> = [
  [/^\.github\/workflows\/|^tools\/ci-scope\.ts$/, 'all'],
  [/^(?:src|migrations|deploy|test\/(?:integration|persistence|temporal|launcher|fixtures))\//, 'all'],
  [/^(?:package(?:-lock)?\.json|\.nvmrc|\.dockerignore)$/, 'all'],
  [/(?:^|\/)(?:tsconfig[^/]*\.json|Dockerfile(?:\.[^/]+)?|[^/]+\.Dockerfile(?:\.dockerignore)?)$/i, 'all'],
  [/^tools\/(?:ci-shards|find-ci-receipt|reasoning-images)\.ts$/, 'all'],
  // The integration suites import the contract fixture and build the launcher stub image.
  [/^test\/(?:contracts\/fixtures\.ts|reasoning\/(?:codex-sample|stub-agent)\.ts)$/, 'all'],
  [/^README\.md$/, 'v2'],
  [/^(?:(?:docs\/adr|dev)\/(?:[^/]+\/)*)?[^/]*\.md$/, 'none'],
  // AC and parity checks consume offline documentation inputs.
  [/^docs\//, 'v2'],
  // Keep new test helpers on the fail-open path until their consumers are known.
  [/^test\/(?:guards\.test\.ts|(?:contracts|reasoning)\/.*\.test\.ts)$/, 'v2'],
  [/^eslint\.config\.ts$|^tools\/(?:check-[^/]+|inputs|lint)\.ts$/, 'v2'],
];

function canSkipMarkdown(path: string): boolean {
  // Match the language lock's dist exclusion even on case-sensitive filesystems.
  return !/(?:^|\/)dist\//i.test(path) && !posix.basename(path).startsWith('.');
}

export function classify(paths: readonly string[], isPlainMarkdown: (path: string) => boolean = () => false): Scope {
  if (paths.length === 0 || paths.length > MAX_FILES) return { v2: true, integration: true };

  let v2 = false;
  for (const path of paths) {
    const tier = rules.find(([pattern]) => pattern.test(path))?.[1] ?? 'all';
    if (tier === 'all') return { v2: true, integration: true };
    v2 ||= tier === 'v2' || !canSkipMarkdown(path) || !isPlainMarkdown(path);
  }
  return { v2, integration: false };
}

function changedPaths(base: string | undefined, head: string | undefined): Map<string, BlobSide[]> {
  const sha = /^[a-f0-9]{40}$/;
  if (!base || !head || !sha.test(base) || !sha.test(head)) {
    throw new Error('Expected the full PR base and head commit SHAs');
  }
  // Keep a rename as a deletion plus an addition so both paths count.
  const diff = execFileSync('git', [
    'diff', '--raw', '--no-abbrev', '-z', '--no-renames', '--no-ext-diff', '--ignore-submodules=none', `${base}...${head}`, '--',
  ], { env: offlineGitEnv });
  const fields = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(diff).split('\0');
  if (fields.pop() !== '' || fields.length % 2 !== 0) throw new Error('Invalid raw Git diff');

  const paths = new Map<string, BlobSide[]>();
  for (let index = 0; index < fields.length; index += 2) {
    const [, oldMode, newMode, oldOid, newOid] =
      /^:([0-7]{6}) ([0-7]{6}) ([a-f0-9]{40}) ([a-f0-9]{40}) [ADMT]$/.exec(fields[index] ?? '') ?? [];
    const path = fields[index + 1];
    if (!oldMode || !newMode || !oldOid || !newOid || !path || paths.has(path)) throw new Error('Invalid raw Git diff entry');
    paths.set(path, [
      { mode: oldMode, oid: oldOid },
      { mode: newMode, oid: newOid },
    ]);
  }
  return paths;
}

function isPlainMarkdown(sides: readonly BlobSide[]): boolean {
  return sides.length > 0 && sides.every(({ mode, oid }) => {
    if (mode !== '100644') return false;
    const blob = execFileSync('git', ['cat-file', 'blob', oid], { env: offlineGitEnv });
    return isUtf8(blob) && !blob.includes(0) && !/^\uFEFF?#!/.test(blob.toString('utf8'));
  });
}

if (import.meta.main) {
  let scope: Scope;
  try {
    const paths = changedPaths(process.argv[2], process.argv[3]);
    scope = classify([...paths.keys()], path => isPlainMarkdown(paths.get(path) ?? []));
  } catch (error) {
    console.warn('CI scope could not be computed. Running all checks.', error);
    scope = { v2: true, integration: true };
  }

  const outputs = `v2=${scope.v2}\nintegration=${scope.integration}\n`;
  const { GITHUB_OUTPUT } = process.env;
  if (GITHUB_OUTPUT) appendFileSync(GITHUB_OUTPUT, outputs);
  else process.stdout.write(outputs);
}
