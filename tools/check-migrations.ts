// Issue #424: one command proves the migration registry, every recovery cut's pinned digests and the
// migration files agree, and prints the exact registry edit a new migration needs.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { migrationRegistry } from '../src/persistence/postgres.ts';

export const migrationFilePattern = /^\d{4}_[a-z0-9_]+\.sql$/u;
// Restore-only script, applied by the recovery/014 path and never by the normal registry.
const restoreOnly = new Set(['0027_policy_recovery.sql']);

const label = (file: string) => String(Number(file.slice(0, 4))).padStart(3, '0');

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
    if (!migrationFilePattern.test(name)) { problems.push(`migrations/${name} does not match ${migrationFilePattern}`); continue; }
    if (!restoreOnly.has(name) && !listed.has(name)) {
      problems.push(`migrations/${name} is not registered; run: npm run migrations:add -- ${name}`);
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
  for (const cut of registry.cuts) {
    // Every cut pins exactly the migrations it applies: a lost pin is refused by migrate() as *_manifest_mismatch.
    for (const name of cut.names) if (!cut.manifest.has(name)) problems.push(`${cut.release} has no pinned digest for ${name}`);
    for (const name of cut.manifest.keys()) if (!cut.names.includes(name)) problems.push(`${cut.release} pins ${name}, which it does not apply`);
  }
  // Historical cuts keep their shipped names (recovery/033 ends at 0034); the head cut is named after its last migration.
  const head = registry.migrations.at(-1);
  if (latest !== undefined && head !== undefined && latest.release !== `recovery/${label(head)}`) {
    problems.push(`${latest.release} ends at ${head}; its release must be recovery/${label(head)}`);
  }
  return problems;
}


/**
 * Issue #424 generator: returns src/persistence/postgres.ts with `name` appended as the new head. The previous head
 * keeps its own named list, manifest and recovery cut; the new cut pins `digest`. Throws when the source does not
 * have the expected registry shape, so a hand edit that drifted from it is noticed instead of patched blindly.
 */
export function registerMigration(source: string, name: string, digest: string): string {
  if (!migrationFilePattern.test(name)) throw new Error(`${name} does not match ${migrationFilePattern}`);
  if (!/^[0-9a-f]{64}$/u.test(digest)) throw new Error('digest must be a SHA-256 hex string');
  const head = /^export const migrations = \[\.\.\.(recovery\d{3}Migrations), '([^']+)'\] as const;$/mu.exec(source);
  if (!head) throw new Error('postgres.ts: `export const migrations = [...recoveryNNNMigrations, ...]` not found');
  const [headLine, chain, last = ''] = head;
  if (source.includes(`'${name}'`)) throw new Error(`${name} is already registered`);
  const previous = label(last);
  const next = label(name);
  // Two branches picking the same number, or a number behind the head, would write a second recovery/<n> key.
  if (Number(name.slice(0, 4)) <= Number(last.slice(0, 4))) {
    throw new Error(`${name} must be numbered after the registry head ${last}; renumber the file`);
  }
  const cut = new RegExp(String.raw`^  'recovery/${previous}': \{ names: migrations, manifest: new Map\(\[\.\.\.(recovery\d{3}Manifest),\n`
    + String.raw`    \['${last.replaceAll('.', '\\.')}', '([0-9a-f]{64})'\]\]\), failure: 'recovery_${previous}' \},\n\} as const;$`, 'mu').exec(source);
  if (!cut) throw new Error(`postgres.ts: inline recovery/${previous} cut for ${last} not found`);
  const [cutText, manifest, lastDigest] = cut;
  const anchor = 'const registryRecoveryCuts = {';
  if (!source.includes(anchor)) throw new Error('postgres.ts: registryRecoveryCuts not found');
  return source
    .replace(headLine, `const recovery${previous}Migrations = [...${chain}, '${last}'] as const;\n`
      + `export const migrations = [...recovery${previous}Migrations, '${name}'] as const;`)
    .replace(anchor, `const recovery${previous}Manifest = new Map([...${manifest},\n  ['${last}', '${lastDigest}']]);\n${anchor}`)
    .replace(cutText, `  'recovery/${previous}': { names: recovery${previous}Migrations, manifest: recovery${previous}Manifest, failure: 'recovery_${previous}' },\n`
      + `  'recovery/${next}': { names: migrations, manifest: new Map([...recovery${previous}Manifest,\n`
      + `    ['${name}', '${digest}']]), failure: 'recovery_${next}' },\n} as const;`);
}

function readFiles(directory: string): Map<string, string> {
  return new Map(readdirSync(directory).filter(name => name.endsWith('.sql'))
    .map(name => [name, readFileSync(`${directory}/${name}`, 'utf8')] as const));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const directory = fileURLToPath(new URL('../migrations', import.meta.url));
  const files = readFiles(directory);
  const add = process.argv.indexOf('--add');
  if (add >= 0) {
    const name = process.argv[add + 1] ?? '';
    const sql = files.get(name);
    if (sql === undefined) { console.error(`migrations/${name} not found`); process.exit(2); }
    const registry = new URL('../src/persistence/postgres.ts', import.meta.url);
    writeFileSync(registry, registerMigration(readFileSync(registry, 'utf8'), name, createHash('sha256').update(sql).digest('hex')));
    console.log(`registered ${name} in src/persistence/postgres.ts; re-run npm run check:migrations`);
    process.exit(0);
  }
  const problems = migrationProblems(migrationRegistry, files);
  if (problems.length > 0) {
    for (const problem of problems) console.error(`check:migrations: ${problem}`);
    process.exit(1);
  }
  console.log(`check:migrations: ${migrationRegistry.migrations.length} migrations, ${migrationRegistry.cuts.length} recovery cuts, digests match`);
}
