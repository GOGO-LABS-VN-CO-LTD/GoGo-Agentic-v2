import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { z } from 'zod';

export const offlineGitEnv = { ...process.env, GIT_NO_LAZY_FETCH: '1' };
export const git = (root: string, ...args: string[]): string =>
  execFileSync('git', args, { cwd: root, env: offlineGitEnv, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });

export const repoRoot = (): string => git(process.cwd(), 'rev-parse', '--show-toplevel').trimEnd();

export function readJson<T>(path: string, schema: z.ZodType<T>): T {
  return parseJson(readFileSync(path, 'utf8'), path, schema);
}

export function parseJson<T>(raw: string, label: string, schema: z.ZodType<T>): T {
  try {
    return schema.parse(JSON.parse(raw));
  } catch (error) {
    throw new Error(`${label}: ${String(error)}`, { cause: error });
  }
}

export function gitEntries(output: string, pattern: RegExp): Map<string, string> {
  const entries = new Map<string, string>();
  for (const entry of output.split('\0')) {
    if (!entry) continue;
    const match = pattern.exec(entry);
    const blob = match?.[1];
    const path = match?.[2];
    if (!blob || !path || entries.has(path)) throw new Error(`Invalid or unmerged Git entry: ${entry}`);
    entries.set(path, blob);
  }
  return entries;
}

export const distPath = /(?:^|\/)dist\//i;
export const javascriptPath = /\.(?:js|jsx|mjs|cjs)$/i;
export const typescriptPath = /\.(?:ts|tsx|mts|cts)$/i;
export const sha = z.string().regex(/^[a-f0-9]{40}$/);
export const nonblank = z.string().trim().min(1);
export const issueId = z.string().regex(/^#(?:[2-9]|[1-3]\d|4[01])$/);
export const v1Repository = 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic';
export const taskId = z.string().regex(/^V2-(?:00[1-9]|0[1-3]\d|040)$/);
export const gates = ['core', 'M', 'H', 'B', 'S'] as const;
export const gate = z.enum(gates);
export type Gate = z.infer<typeof gate>;

export function compareSets<T>(actual: Iterable<T>, expected: Iterable<T>, label: string): void {
  const seen = new Set(actual);
  const wanted = new Set(expected);
  const missing = [...wanted].filter((item) => !seen.has(item));
  const extra = [...seen].filter((item) => !wanted.has(item));
  if (missing.length || extra.length) {
    throw new Error(`${label}: missing [${missing.join(', ')}], extra [${extra.join(', ')}]`);
  }
}

export function unique<T>(values: T[], label: string): void {
  const seen = new Set<T>();
  const duplicates = new Set<T>();
  for (const value of values) {
    if (seen.has(value)) duplicates.add(value);
    seen.add(value);
  }
  if (duplicates.size) throw new Error(`${label}: duplicate [${[...duplicates].join(', ')}]`);
}

export function runCheck(check: () => void): void {
  try {
    check();
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
