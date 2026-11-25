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
    "import './brain/adapters/cognee.ts'",
    "import '../tools/benchmark-judge.ts'",
  ];
  for (const fixture of [...sql, ...provider]) {
    assert.ok(brainBoundaryViolations(new Map([['src/application.ts', fixture]])).length, fixture);
  }
  assert.ok(brainBoundaryViolations(new Map([
    ['src/brain/adapters/example.ts', "fetch('https://provider.example')"],
  ])).length);
  assert.ok(brainBoundaryViolations(new Map([
    ['src/application.ts', "import { dataset } from './table.ts'; sql.query('SELECT * FROM ' + dataset)"],
    ['src/table.ts', "export const dataset = 'v2.' + 'chunks'"],
  ])).length);
  assert.ok(brainBoundaryViolations(new Map([['src/legacy.js', 'export {}']])).length);
  assert.deepEqual(brainBoundaryViolations(new Map([
    ['src/application.ts', "sql.query('SELECT document_id FROM v2.documents WHERE brain_id = $1', [brain])"],
    ['src/brain/adapters/cognee.ts', "import sdk from 'test-provider-sdk'; fetch('https://provider.example')"],
    ['test/historical.js', 'export {}'],
  ])), []);
});

void test('Brain boundary allows the OpenRouter transport only in src/reasoning/api-turn.ts', () => {
  const code = [
    "const endpoint = 'https://openrouter.ai/api/v1/chat/completions';",
    'export function openRouterTurn(key: string, fetcher: typeof fetch = fetch) { return fetcher(endpoint); }',
  ].join('\n');
  assert.deepEqual(brainBoundaryViolations(new Map([['src/reasoning/api-turn.ts', code]])), []);
  const other = 'src/reasoning/other/api-turn.ts';
  assert.deepEqual(brainBoundaryViolations(new Map([[other, code]])), [
    `${other}:1: direct transport or retrieval implementation outside the Brain adapter`,
    `${other}:2: direct transport or retrieval implementation outside the Brain adapter`,
    `${other}:2: direct transport or retrieval implementation outside the Brain adapter`,
    `${other}:2: computed or aliased transport outside the Brain adapter`,
  ]);
});

void test('Brain boundary still blocks Cognee and other forbidden transports in src/reasoning/api-turn.ts', () => {
  for (const literal of ['cognee', 'brain-net', 'http://cognee:8000/api/v1/search',
    'https://cognee.example/api/v1', 'https://openai.com/v1/chat/completions',
    'https://openrouter.ai/api/v1/models']) {
    const files = new Map([['src/reasoning/api-turn.ts', `const endpoint = '${literal}';`]]);
    assert.match(brainBoundaryViolations(files).join('\n'), /direct transport or retrieval implementation/, literal);
  }
  for (const code of ['const send = fetch;', 'globalThis["fe" + "tch"](url)']) {
    const files = new Map([['src/reasoning/api-turn.ts', code]]);
    assert.match(brainBoundaryViolations(files).join('\n'), /computed or aliased transport/, code);
  }
  const files = new Map([['src/reasoning/api-turn.ts', "import '../brain/adapters/provider.ts';"]]);
  assert.match(brainBoundaryViolations(files).join('\n'), /unapproved module boundary/);
});

void test('Brain boundary resolves aliased, wrapped, destructured and re-exported SQL sinks', () => {
  const sqlCases = [
    "const q = sql.query; q(\`SELECT * FROM \${process.env.TABLE}\`)",
    "const q = sql.query; const run = (s: string) => q(s); run(process.env.STATEMENT)",
    "const q = sql.query; consume({ q })",
    "const { ['qu' + 'ery']: run } = sql; run(process.env.STATEMENT)",
    "const run = sql[process.env.METHOD]; run(process.env.STATEMENT)",
    "const run = sql[enabled ? 'other' : 'query']; run(process.env.STATEMENT)",
  ];
  for (const code of sqlCases) {
    assert.match(brainBoundaryViolations(new Map([['src/application.ts', code]])).join('\n'),
      /SQL statement cannot be resolved|computed call target cannot be resolved|boundary reference escapes/, code);
  }
  const reexport = new Map([
    ['src/statements.ts', 'export const run = sql.query;'],
    ['src/barrel.ts', "export { run as execute } from './statements.ts'"],
    ['src/application.ts', "import { execute as query } from './barrel.ts'; query(process.env.STATEMENT)"],
  ]);
  assert.match(brainBoundaryViolations(reexport).join('\n'), /src\/application.ts:1: SQL statement cannot be resolved/);
  reexport.set('src/application.ts', "import * as statements from './barrel.ts'; statements.execute(process.env.STATEMENT)");
  assert.match(brainBoundaryViolations(reexport).join('\n'), /src\/application.ts:1: SQL statement cannot be resolved/);
  reexport.set('src/application.ts', "import * as statements from './barrel.ts'; const { execute: run } = statements; run(process.env.STATEMENT)");
  assert.match(brainBoundaryViolations(reexport).join('\n'), /src\/application.ts:1: SQL statement cannot be resolved/);
  reexport.set('src/application.ts', "import { execute } from './barrel.ts'; const run = () => execute('SELECT id FROM v2.documents'); run()");
  assert.deepEqual(brainBoundaryViolations(reexport), []);
});

void test('Brain boundary resolves loader aliases and refuses unknown transport lookups', () => {
  const loader = new Map([
    ['src/persistence/postgres.ts', 'import { createRequire as makeLoader } from "node:module"; const load = makeLoader(import.meta.url);'],
  ]);
  const setup = loader.get('src/persistence/postgres.ts');
  loader.set('src/persistence/postgres.ts', setup + " const alias = load; alias('pg');");
  assert.deepEqual(brainBoundaryViolations(loader), []);
  for (const code of [
    "const alias = load; alias(process.env.SDK)",
    "const run = (name: string) => load(name); run(process.env.SDK)",
    "const { require: alias } = module; alias(process.env.SDK)",
  ]) {
    loader.set('src/persistence/postgres.ts', setup + code);
    assert.match(brainBoundaryViolations(loader).join('\n'), /unapproved module boundary/, code);
  }

  loader.set('src/persistence/postgres.ts', setup + ' export { load };');
  loader.set('src/loader.ts', "export { load as resolve } from './persistence/postgres.ts'");
  loader.set('src/application.ts', "import { resolve as run } from './loader.ts'; run(process.env.SDK)");
  assert.match(brainBoundaryViolations(loader).join('\n'), /src\/application.ts:1: provider SDK, MCP or unapproved module boundary/);

  const transports = [
    'globalThis[process.env.TRANSPORT](url)',
    'const ambient = globalThis; const request = ambient["fe" + "tch"]; request(url)',
    'const ambient = globalThis; const { [process.env.TRANSPORT]: request } = ambient; request(url)',
    'const { ["fe" + "tch"]: request } = globalThis; request(url)',
    'const request = (key: string) => globalThis[key]; request(process.env.TRANSPORT)(url)',
  ];
  for (const code of transports) {
    assert.match(brainBoundaryViolations(new Map([['src/application.ts', code]])).join('\n'), /transport/, code);
  }
  assert.deepEqual(brainBoundaryViolations(new Map([
    ['src/application.ts', "const { ['qu' + 'ery']: run } = sql; run('SELECT id FROM v2.documents'); const ambient = globalThis; ambient['setTimeout'](work, 1)"],
  ])), []);
});

void test('Brain boundary checks calls through destructured parameters', () => {
  const fixtures: [string, RegExp][] = [
    ['const run = ({ query }: Sql) => query(`SELECT * FROM ${x}`)', /SQL statement cannot be resolved/],
    ['function run([{ db: { query: exec = fallback } = sql }] = clients) { exec(statement) }', /SQL statement cannot be resolved/],
    ['const run = ({ module: { require: load } } = context) => load(sdk)', /unapproved module boundary/],
    ['const run = ({ ["fe" + "tch"]: send }) => send(url)', /aliased transport/],
    ['const run = ([send = globalThis["fe" + "tch"]]) => send(url)', /aliased transport/],
    ['const run = ({ [key]: exec }) => exec(statement)', /computed call target/],
    ['const run = ([, [exec]] = rows) => exec(statement)', /computed call target/],
    ['const run = ({ exec = fallback }) => exec(statement)', /computed call target/],
  ];
  for (const [code, expected] of fixtures) {
    assert.match(brainBoundaryViolations(new Map([['src/application.ts', code]])).join('\n'), expected, code);
  }
  const safe = "const run = ([{ query: exec }] = clients) => exec('SELECT id FROM v2.documents')";
  assert.deepEqual(brainBoundaryViolations(new Map([['src/application.ts', safe]])), []);
});

void test('native broker HTTPS is private to the listener boundary', () => {
  const files = new Map([
    ['src/brain/broker-native-auth.ts', "import { request } from 'node:https'; export { request };"],
    ['src/brain/broker-ipc-server.ts', "import './broker-native-auth.js';"],
    ['src/brain/broker-ipc-client.ts', "import './broker-native-auth.js';"],
    ['src/reasoning/worker.ts', "import { request } from 'node:https';"],
  ]);
  assert.deepEqual(brainBoundaryViolations(files), [
    'src/brain/broker-ipc-client.ts:1: provider SDK, MCP or unapproved module boundary',
    'src/reasoning/worker.ts:1: provider SDK, MCP or unapproved module boundary',
  ]);
});
