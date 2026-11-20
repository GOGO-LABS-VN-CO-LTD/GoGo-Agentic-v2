import assert from 'node:assert/strict';
import { test } from 'node:test';
import { brainBoundaryViolations } from '../../tools/check-brain-boundary.ts';

void test('Brain boundary detects SQL, direct and indirect provider transports, MCP and application JS', () => {
  const sql = [
    "sql.query('SELECT * FROM v2.chunks')",
    "sql.query('SELECT c.digest FROM \"v2\" . \"chunks\" AS c')",
    'sql.query(`SELECT * FROM\n v2 .\n chunks c`)',
    "sql.query('SELECT * FROM v2./* fixture */chunks AS c')",
    "const schema = 'v2'; const table = 'ch' + 'unks'; sql.query(`SELECT * FROM ${schema}.${table} AS alias`)",
    "const table = ['v2', 'chunks'].join('.'); sql.query('SELECT * FROM ' + table)",
    "sql.query('SELECT * FROM chunks AS c')",
    "sql.query(`SELECT * FROM ${process.env.TABLE}`)",
    "sql.query('SELECT ts_rank(tokens, q) FROM v2.documents')",
    "sql.query('SELECT id FROM v2.documents ORDER BY v OPERATOR(public.<=>) $1')",
    "const cosineSimilarity = (a: number, b: number) => a * b",
  ];
  const provider = [
    "import sdk from 'openai'",
    "export * from '@anthropic-ai/sdk'",
    "const name = '@modelcontextprotocol/' + 'sdk/client'; await import(name)",
    "await import('cog' + 'nee')",
    "fetch('https://search.internal/api')",
    "const transport = globalThis['fetch']; transport(process.env.URL)",
    "globalThis['fe' + 'tch'](process.env.URL)",
    "import { request } from 'node:https'",
    "import './brain/adapters/provider.ts'",
    "import '../tools/benchmark-judge.ts'",
  ];
  for (const fixture of [...sql, ...provider]) {
    assert.ok(brainBoundaryViolations(new Map([['src/application.ts', fixture]])).length, fixture);
  }
  assert.ok(brainBoundaryViolations(new Map([
    ['src/application.ts', "import { dataset } from './table.ts'; sql.query('SELECT * FROM ' + dataset)"],
    ['src/table.ts', "export const dataset = 'v2.' + 'chunks'"],
  ])).length);
  assert.ok(brainBoundaryViolations(new Map([['src/legacy.js', 'export {}']])).length);
  assert.deepEqual(brainBoundaryViolations(new Map([
    ['src/application.ts', "sql.query('SELECT document_id FROM v2.documents WHERE brain_id = $1', [brain])"],
    ['src/brain/adapters/example.ts', "import sdk from 'test-provider-sdk'; fetch('https://provider.example')"],
    ['test/historical.js', 'export {}'],
  ])), []);
});
