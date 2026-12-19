import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { migrationProblems, registerMigration, type Registry } from '../../tools/check-migrations.ts';
import { latestRecoveryRelease, migrationRegistry, migrations, migrationsFrom } from '../../src/persistence/postgres.ts';
import { assertMigrationUpgrade } from '../integration/g5-entry.ts';

const hash = (sql: string) => createHash('sha256').update(sql).digest('hex');
const files = new Map([['0001_a.sql', 'a;'], ['0002_b.sql', 'b;'], ['0003_c.sql', 'c;']]);
const manifest = (names: string[]) => new Map(names.map(name => [name, hash(files.get(name) ?? '')]));
const good: Registry = {
  migrations: ['0001_a.sql', '0002_b.sql', '0003_c.sql'],
  cuts: [
    { release: 'recovery/002', names: ['0001_a.sql', '0002_b.sql'], manifest: manifest(['0001_a.sql', '0002_b.sql']) },
    { release: 'recovery/003', names: ['0001_a.sql', '0002_b.sql', '0003_c.sql'], manifest: manifest(['0001_a.sql', '0002_b.sql', '0003_c.sql']) },
  ],
};

void test('#424 a consistent registry passes', () => {
  assert.deepEqual(migrationProblems(good, files), []);
});

void test('#424 an unregistered migration file is reported with the add command', () => {
  const problems = migrationProblems(good, new Map([...files, ['0004_d.sql', 'd;']]));
  assert.ok(problems.some(problem => /0004_d\.sql is not registered.*npm run migrations:add -- 0004_d\.sql/u.test(problem)));
});

void test('#424 an edited migration no longer matches its pinned digest', () => {
  const problems = migrationProblems(good, new Map([...files, ['0002_b.sql', 'b changed;']]));
  assert.ok(problems.some(problem => problem.includes('recovery/002 pins 0002_b.sql')));
  assert.ok(problems.some(problem => problem.includes('recovery/003 pins 0002_b.sql')));
});

void test('#424 a reused migration number is rejected', () => {
  const problems = migrationProblems(good, new Map([...files, ['0003_other.sql', 'x;']]));
  assert.ok(problems.some(problem => /share the number 0003/u.test(problem)));
});

void test('#424 the latest cut must cover and pin the whole registry', () => {
  const stale: Registry = { ...good, cuts: [good.cuts[0]!] };
  assert.ok(migrationProblems(stale, files).some(problem => /does not cover the full registry/u.test(problem)));
  const unpinned: Registry = { ...good, cuts: [good.cuts[0]!, { ...good.cuts[1]!, manifest: manifest(['0001_a.sql', '0002_b.sql']) }] };
  assert.ok(migrationProblems(unpinned, files).some(problem => /no pinned digest for 0003_c\.sql/u.test(problem)));
  // Losing the first pin of an early cut (inherited by every later manifest) is reported, not skipped.
  const firstLost: Registry = { ...good, cuts: good.cuts.map(cut => ({ ...cut, manifest: new Map([...cut.manifest].filter(([name]) => name !== '0001_a.sql')) })) };
  assert.ok(migrationProblems(firstLost, files).some(problem => problem === 'recovery/002 has no pinned digest for 0001_a.sql'));
  assert.ok(migrationProblems(firstLost, files).some(problem => problem === 'recovery/003 has no pinned digest for 0001_a.sql'));
  // A new head still labelled with the previous release is reported.
  const relabelled: Registry = { ...good, cuts: [good.cuts[0]!, { ...good.cuts[1]!, release: 'recovery/002' }] };
  assert.ok(migrationProblems(relabelled, files).some(problem => /ends at 0003_c\.sql; its release must be recovery\/003/u.test(problem)));
});

void test('#424 registry order and missing files are reported', () => {
  const reordered: Registry = { ...good, migrations: ['0002_b.sql', '0001_a.sql', '0003_c.sql'] };
  assert.ok(migrationProblems(reordered, files).some(problem => /order differs/u.test(problem)));
  const missing = new Map(files); missing.delete('0003_c.sql');
  assert.ok(migrationProblems(good, missing).some(problem => /0003_c\.sql does not exist/u.test(problem)));
});

void test('#424 the generator appends a head with its own cut and keeps the previous head pinned', () => {
  const source = readFileSync(new URL('../../src/persistence/postgres.ts', import.meta.url), 'utf8');
  const last = migrations.at(-1)!;
  const previous = String(Number(last.slice(0, 4))).padStart(3, '0');
  const name = `${String(Number(last.slice(0, 4)) + 1).padStart(4, '0')}_generated_probe.sql`;
  const next = String(Number(name.slice(0, 4))).padStart(3, '0');
  const digest = hash('probe;');
  const generated = registerMigration(source, name, digest);
  assert.match(generated, new RegExp(`^const recovery${previous}Migrations = \\[\\.\\.\\.recovery\\d{3}Migrations, '${last.replaceAll('.', '\\.')}'\\] as const;$`, 'mu'));
  assert.match(generated, new RegExp(`^export const migrations = \\[\\.\\.\\.recovery${previous}Migrations, '${name}'\\] as const;$`, 'mu'));
  assert.match(generated, new RegExp(`^const recovery${previous}Manifest = new Map\\(\\[\\.\\.\\.recovery\\d{3}Manifest,\\n  \\['${last.replaceAll('.', '\\.')}', '[0-9a-f]{64}'\\]\\]\\);$`, 'mu'));
  assert.ok(generated.includes(`  'recovery/${previous}': { names: recovery${previous}Migrations, manifest: recovery${previous}Manifest, failure: 'recovery_${previous}' },`));
  assert.ok(generated.includes(`  'recovery/${next}': { names: migrations, manifest: new Map([...recovery${previous}Manifest,\n    ['${name}', '${digest}']]), failure: 'recovery_${next}' },\n} as const;`));
  // The generated source is itself in the shape the generator accepts: the next migration chains on it.
  const after = registerMigration(generated, `${String(Number(name.slice(0, 4)) + 1).padStart(4, '0')}_second_probe.sql`, hash('second;'));
  assert.ok(after.includes(`const recovery${next}Migrations = [...recovery${previous}Migrations, '${name}'] as const;`));
  assert.throws(() => registerMigration(generated, name, digest), /already registered/u);
  // A second branch that picked the same number under another name is refused before anything is written.
  assert.throws(() => registerMigration(generated, `${name.slice(0, 4)}_other_branch.sql`, digest), /must be numbered after the registry head/u);
  assert.throws(() => registerMigration(source, `0001_behind_head.sql`, digest), /must be numbered after the registry head/u);
  assert.throws(() => registerMigration(source, 'bad name.sql', digest), /does not match/u);
  assert.throws(() => registerMigration(source.replace('export const migrations', 'export const other'), name, digest), /not found/u);
});

void test('#424 a misnamed .sql file in migrations/ is reported, not skipped', () => {
  const problems = migrationProblems(good, new Map([...files, ['4_typo.sql', 'x;']]));
  assert.ok(problems.some(problem => /migrations\/4_typo\.sql does not match/u.test(problem)));
});

void test('#424 the real registry exposes the latest cut and derived slices', () => {
  assert.equal(migrationRegistry.cuts.at(-1)?.release, latestRecoveryRelease);
  assert.deepEqual(migrationRegistry.cuts.at(-1)?.names, migrations);
  const tail = migrationsFrom('0065_run_checkpoints.sql');
  assert.equal(tail[0], '0065_run_checkpoints.sql');
  assert.equal(tail.at(-1), migrations.at(-1));
  assert.throws(() => migrationsFrom('9999_missing.sql' as (typeof migrations)[number]), /unknown migration/u);
  // #499 F-01: 0093 removed CREATE, so 0094 needs it only for the ownership transfer.
  const migration = (name: string) => readFileSync(new URL(`../../migrations/${name}`, import.meta.url), 'utf8');
  assert.match(migration('0093_g5_owner_recovery.sql'), /REVOKE CREATE ON SCHEMA v2 FROM v2_policy;\s*$/u);
  assert.match(migration('0094_g5_pre_publish_release.sql'),
    /GRANT CREATE ON SCHEMA v2 TO v2_policy;\s*ALTER FUNCTION v2\.release_stopped_claim\(text,jsonb,v2\.digest,v2\.digest\) OWNER TO v2_policy;\s*REVOKE CREATE ON SCHEMA v2 FROM v2_policy;/u);
});

void test('#424 recovery/064 upgrade rejects an extra history row before 0065', () => {
  const before = migrations.slice(0, migrations.indexOf('0064_request_identity.sql') + 1).map(name => ({ name }));
  const expected = migrationsFrom('0065_run_checkpoints.sql');
  const appended = expected.map(name => ({ name }));
  assertMigrationUpgrade(before, [...before, ...appended], expected);
  assert.throws(() => assertMigrationUpgrade(before, [...before, { name: 'unexpected.sql' }, ...appended], expected),
    assert.AssertionError);
});
