// Issue #425: a v2 table created by a migration must declare its I-MTX-1 intent in
// test/integration/s5-table-rules.ts. This runs offline in `npm run check`, so a missing rule fails on the
// host instead of inside the PostgreSQL integration slot. The intent itself stays authored: nothing here
// derives a rule from grants or policies.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { migrationRegistry } from '../src/persistence/postgres.ts';
import { S5_TABLE_RULES } from '../test/integration/s5-table-rules.ts';

const name = String.raw`(?:"?v2"?\.)"?([a-z_][a-z0-9_]*)"?`;

/** Tables in schema v2 after applying the migrations in order (create, rename, drop). */
export function migratedTables(migrations: readonly (readonly [string, string])[]): Set<string> {
  const tables = new Set<string>();
  const statement = new RegExp(String.raw`CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?${name}`
    + String.raw`|ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?${name}\s+RENAME\s+TO\s+"?([a-z_][a-z0-9_]*)"?`
    + String.raw`|DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?((?:${name}\s*,?\s*)+)`, 'giu');
  for (const [, sql] of migrations) {
    const text = sql.replace(/--[^\n]*/gu, '');
    for (const match of text.matchAll(statement)) {
      if (match[1]) tables.add(match[1].toLowerCase());
      else if (match[2] && match[3]) { tables.delete(match[2].toLowerCase()); tables.add(match[3].toLowerCase()); }
      else if (match[4]) {
        for (const dropped of match[4].matchAll(new RegExp(name, 'giu'))) tables.delete((dropped[1] ?? '').toLowerCase());
      }
    }
  }
  return tables;
}

export function intentProblems(tables: ReadonlySet<string>, rules: Readonly<Record<string, unknown>>): string[] {
  const problems: string[] = [];
  for (const table of [...tables].sort()) {
    if (!Object.hasOwn(rules, table)) {
      problems.push(`v2.${table} has no I-MTX-1 rule; add to S5_TABLE_RULES in test/integration/s5-table-rules.ts, e.g. `
        + `\`${table}: rule(none),\` when v2_app holds no privilege, otherwise the cells its GRANT and POLICY allow`);
    }
  }
  for (const table of Object.keys(rules).sort()) {
    if (!tables.has(table)) problems.push(`S5_TABLE_RULES names ${table}, which no migration leaves in schema v2`);
  }
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // The runner's registry order (merge order), not file-name order; restore-only scripts are not in it.
  const directory = new URL('../migrations/', import.meta.url);
  const migrations = migrationRegistry.migrations.map(file => [file, readFileSync(new URL(file, directory), 'utf8')] as const);
  const problems = intentProblems(migratedTables(migrations), S5_TABLE_RULES);
  for (const problem of problems) console.error(`check:rls-intent: ${problem}`);
  if (problems.length > 0) process.exit(1);
  console.log(`check:rls-intent: ${Object.keys(S5_TABLE_RULES).length} v2 tables declare I-MTX-1 intent`);
}
