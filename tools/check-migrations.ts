// Issue #424: one command proves the migration registry, every recovery cut's pinned digests and the
// migration files agree, and prints the exact registry edit a new migration needs.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { migrationRegistry } from '../src/persistence/postgres.ts';

export const migrationFilePattern = /^\d{4}_[a-z0-9_]+\.sql$/u;
// Restore-only script, applied by the recovery/014 path and never by the normal registry.
const restoreOnly = new Set(['0027_policy_recovery.sql']);

export type Registry = { migrations: readonly string[];
  cuts: readonly { release: string; names: readonly string[]; manifest: ReadonlyMap<string, string> }[] };

export function migrationProblems(registry: Registry, files: ReadonlyMap<string, string>): string[] {
  const problems: string[] = [];
  const digest = (name: string) => {
    const sql = files.get(name);
    return sql === undefined ? undefined : createHash('sha256').update(sql).digest('hex');
  };
  const listed = new Set(registry.migrations);
  if (listed.size !== registry.migrations.length) problems.push('a migration is listed more than once in the registry');
  for (const name of registry.migrations) {
    if (!migrationFilePattern.test(name)) problems.push(`registry name ${name} does not match ${migrationFilePattern}`);
    if (!files.has(name)) problems.push(`registry names ${name} but migrations/${name} does not exist`);
  }
  for (const name of [...files.keys()].sort()) {
    if (!restoreOnly.has(name) && !listed.has(name)) {
      problems.push(`migrations/${name} is not registered; run: node --import tsx tools/check-migrations.ts --suggest ${name}`);
    }
  }
  const sorted = [...registry.migrations].sort();
  if (sorted.some((name, index) => name !== registry.migrations[index])) problems.push('registry order differs from file name order');
  const prefixes = new Map<string, string>();
  for (const name of files.keys()) {
    const prefix = name.slice(0, 4);
    const other = prefixes.get(prefix);
    if (other !== undefined) problems.push(`migrations ${other} and ${name} share the number ${prefix}`);
    prefixes.set(prefix, name);
  }
  const latest = registry.cuts.at(-1);
  if (latest === undefined) problems.push('no recovery cut is registered');
  else if (latest.names.join('\n') !== registry.migrations.join('\n')) {
    problems.push(`latest recovery cut ${latest.release} does not cover the full registry`);
  }
  for (const cut of registry.cuts) {
    if (cut.names.join('\n') !== registry.migrations.slice(0, cut.names.length).join('\n')) {
      problems.push(`${cut.release} is not a prefix of the registry`);
    }
    for (const [name, pinned] of cut.manifest) {
      const actual = digest(name);
      if (actual !== undefined && actual !== pinned) problems.push(`${cut.release} pins ${name} as ${pinned} but the file hashes to ${actual}`);
    }
  }
  if (latest !== undefined) {
    const pinnedFrom = registry.migrations.findIndex(name => latest.manifest.has(name));
    for (const name of registry.migrations.slice(pinnedFrom < 0 ? registry.migrations.length : pinnedFrom)) {
      if (!latest.manifest.has(name)) problems.push(`${latest.release} has no pinned digest for ${name}`);
    }
  }
  return problems;
}

export function suggestion(registry: Registry, name: string, sql: string): string {
  const previous = String(Number(registry.migrations.at(-1)?.slice(0, 4))).padStart(3, '0');
  const latest = registry.cuts.at(-1);
  const number = String(Number(name.slice(0, 4))).padStart(3, '0');
  const hash = createHash('sha256').update(sql).digest('hex');
  return [
    `Register ${name} in src/persistence/postgres.ts:`,
    `  1. Rename the current \`export const migrations = [...]\` to \`const recovery${previous}Migrations\`.`,
    `  2. export const migrations = [...recovery${previous}Migrations, '${name}'] as const;`,
    `  3. Lift the inline manifest of ${latest?.release ?? 'the latest cut'} into a named const and add`,
    `     'recovery/${number}': { names: migrations, manifest: new Map([...<previous manifest>,`,
    `       ['${name}', '${hash}']]), failure: 'recovery_${number}' },`,
    `  4. Run npm run check:migrations.`,
  ].join('\n');
}

function readFiles(directory: string): Map<string, string> {
  return new Map(readdirSync(directory).filter(name => migrationFilePattern.test(name))
    .map(name => [name, readFileSync(`${directory}/${name}`, 'utf8')] as const));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const directory = fileURLToPath(new URL('../migrations', import.meta.url));
  const files = readFiles(directory);
  const suggest = process.argv.indexOf('--suggest');
  if (suggest >= 0) {
    const name = process.argv[suggest + 1] ?? '';
    const sql = files.get(name);
    if (sql === undefined) { console.error(`migrations/${name} not found`); process.exit(2); }
    console.log(suggestion(migrationRegistry, name, sql));
    process.exit(0);
  }
  const problems = migrationProblems(migrationRegistry, files);
  if (problems.length > 0) {
    for (const problem of problems) console.error(`check:migrations: ${problem}`);
    process.exit(1);
  }
  console.log(`check:migrations: ${migrationRegistry.migrations.length} migrations, ${migrationRegistry.cuts.length} recovery cuts, digests match`);
}
