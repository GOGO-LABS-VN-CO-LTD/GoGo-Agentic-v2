import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { migrationProblems, suggestion, type Registry } from '../../tools/check-migrations.ts';
import { latestRecoveryRelease, migrationRegistry, migrations, migrationsFrom } from '../../src/persistence/postgres.ts';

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

void test('#424 an unregistered migration file is reported with the suggest command', () => {
  const problems = migrationProblems(good, new Map([...files, ['0004_d.sql', 'd;']]));
  assert.ok(problems.some(problem => /0004_d\.sql is not registered.*--suggest 0004_d\.sql/u.test(problem)));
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
});

void test('#424 registry order and missing files are reported', () => {
  const reordered: Registry = { ...good, migrations: ['0002_b.sql', '0001_a.sql', '0003_c.sql'] };
  assert.ok(migrationProblems(reordered, files).some(problem => /order differs/u.test(problem)));
  const missing = new Map(files); missing.delete('0003_c.sql');
  assert.ok(migrationProblems(good, missing).some(problem => /0003_c\.sql does not exist/u.test(problem)));
});

void test('#424 suggestion prints the registry edit with the file digest', () => {
  const text = suggestion(good, '0004_d.sql', 'd;');
  assert.match(text, /recovery003Migrations, '0004_d\.sql'/u);
  assert.match(text, new RegExp(`'0004_d\\.sql', '${hash('d;')}'`, 'u'));
  assert.match(text, /'recovery\/004'/u);
});

void test('#424 the real registry exposes the latest cut and derived slices', () => {
  assert.equal(migrationRegistry.cuts.at(-1)?.release, latestRecoveryRelease);
  assert.deepEqual(migrationRegistry.cuts.at(-1)?.names, migrations);
  const tail = migrationsFrom('0065_run_checkpoints.sql');
  assert.equal(tail[0], '0065_run_checkpoints.sql');
  assert.equal(tail.at(-1), migrations.at(-1));
  assert.throws(() => migrationsFrom('9999_missing.sql' as (typeof migrations)[number]), /unknown migration/u);
});
