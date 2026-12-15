import assert from 'node:assert/strict';
import { test } from 'node:test';
import { intentProblems, migratedTables } from '../../tools/check-rls-intent.ts';

void test('#425 migrated tables follow create, rename and drop in order', () => {
  const tables = migratedTables([
    ['0001_a.sql', 'CREATE TABLE v2.alpha (id int);\nCREATE TABLE IF NOT EXISTS v2.beta (id int);\n-- CREATE TABLE v2.commented (id int);'],
    ['0002_b.sql', 'ALTER TABLE v2.beta RENAME TO gamma;\nCREATE TABLE public.outside (id int);'],
    ['0003_c.sql', 'DROP TABLE IF EXISTS v2.alpha;\ncreate table v2.delta (id int);'],
  ]);
  assert.deepEqual([...tables].sort(), ['delta', 'gamma']);
});

void test('#425 a table without a rule and a rule without a table both fail with the fix named', () => {
  const problems = intentProblems(new Set(['kept', 'added']), { kept: {}, gone: {} });
  assert.ok(problems.some(problem => problem.startsWith('v2.added has no I-MTX-1 rule') && problem.includes('added: rule(none),')));
  assert.ok(problems.some(problem => problem.includes('S5_TABLE_RULES names gone')));
  assert.deepEqual(intentProblems(new Set(['kept']), { kept: {} }), []);
});
