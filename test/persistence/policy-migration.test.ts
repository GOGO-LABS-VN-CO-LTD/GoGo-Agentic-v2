import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';
import { OPERATION_REGISTRY, TELEGRAM_CALLBACK_REGISTRY } from '../../src/contracts/policy.ts';

const directory = new URL('../../migrations/', import.meta.url);

// The SQL receipt functions are a second copy of the registry. Read the latest definition of each.
function latestDefinition(files: readonly (readonly [string, string])[], name: string) {
  let found: { file: string; text: string; body: string } | undefined;
  for (const [file, text] of files) {
    const pattern = new RegExp(`CREATE (?:OR REPLACE )?FUNCTION v2\\.${name}\\(`, 'g');
    for (const match of text.matchAll(pattern)) {
      const end = text.indexOf('$$;', text.indexOf('$$', match.index) + 2);
      found = { file, text, body: text.slice(match.index, end) };
    }
  }
  return found;
}

function receiptOperations(files: readonly (readonly [string, string])[]) {
  const allow = latestDefinition(files, 'record_policy_allow');
  if (!allow) return assert.fail('record_policy_allow is not defined');
  const rows: { operation: string; kind: string; privilege: string }[] = [];
  for (const block of allow.body.matchAll(/WHEN '([a-z_]+)' THEN CASE([\s\S]*?)\bEND\b/g)) {
    for (const branch of (block[2] ?? '').matchAll(/WHEN operation (?:= '([^']+)'|IN \(([^)]*)\)) THEN '([a-z_]+)'/g)) {
      const operations = branch[1] ? [branch[1]] : Array.from((branch[2] ?? '').matchAll(/'([^']+)'/g), item => item[1] ?? '');
      for (const operation of operations) rows.push({ operation, kind: block[1] ?? '', privilege: branch[3] ?? '' });
    }
  }
  const definers: { operation: string; writer: string }[] = [];
  for (const writer of ['delegate_grant', 'issue_root_grant', 'bind_identity', 'authorize_revocation']) {
    const body = latestDefinition(files, writer)?.body ?? '';
    for (const match of body.matchAll(/(?:append_policy_decision\(receipt, |\n\s*)'([a-z_.]+)', 'allow', 'allow'/g)) {
      definers.push({ operation: match[1] ?? '', writer });
    }
  }
  return { allow, rows, definers };
}

function migrationFiles() {
  return readdirSync(directory).filter(name => /^\d{4}_.*\.sql$/.test(name)).sort()
    .map(name => [name, readFileSync(new URL(name, directory), 'utf8')] as const);
}

await test('D-34 allow-receipt bindings match the operation registry and its privileges', () => {
  const files = migrationFiles();
  const { allow, rows, definers } = receiptOperations(files);
  const sqlOperations = [...rows.map(row => row.operation), ...definers.map(row => row.operation)];
  // Reconciliation supports legacy attempts, and usage.append also supports direct invocation metering.
  for (const row of OPERATION_REGISTRY) {
    assert.equal(sqlOperations.filter(operation => operation === row.operationId).length,
      ['effect.reconcile', 'usage.append'].includes(row.operationId) ? 2 : 1, 'allow-receipt writers for ' + row.operationId);
  }
  assert.deepEqual(rows.filter(row => row.kind === 'legacy_attempt'),
    [{ operation: 'effect.reconcile', kind: 'legacy_attempt', privilege: 'dispatch' }]);
  assert.deepEqual(rows.filter(row => row.operation === 'usage.append'),
    [{ operation: 'usage.append', kind: 'command', privilege: 'finance' },
      { operation: 'usage.append', kind: 'invocation', privilege: 'finance' }]);
  // D-37: every Telegram command is an unlinked ingress check; the domain command carries the linked receipt.
  const telegram = OPERATION_REGISTRY.filter(row => row.operationId.startsWith('telegram.command.'));
  assert.equal(telegram.length, 11);
  for (const row of telegram) {
    assert.deepEqual(rows.filter(sql => sql.operation === row.operationId).map(sql => [sql.kind, sql.privilege]),
      [['read', row.privilege]], row.operationId);
  }
  const registry = new Map(OPERATION_REGISTRY.map(row => [row.operationId as string, row]));
  for (const operation of sqlOperations) assert.ok(registry.has(operation), 'SQL operation missing from the registry: ' + operation);
  for (const row of rows) {
    assert.equal(row.privilege, registry.get(row.operation)?.privilege, 'privilege of ' + row.operation + ' (' + row.kind + ')');
  }
  // The four definer mutations bind `command`: three through require_policy_mutation, revocation through revoke_authorized.
  assert.deepEqual(definers.map(row => row.operation).sort(), ['grant.delegate', 'grant.issue_root', 'grant.revoke', 'identity.bind']);
  for (const row of definers) assert.equal(registry.get(row.operation)?.privilege, 'command', row.operation);
  assert.match(latestDefinition(files, 'require_policy_mutation')?.body ?? '', /v2\.binding\('command'\)/);
  for (const writer of ['delegate_grant', 'issue_root_grant', 'bind_identity']) {
    assert.match(latestDefinition(files, writer)?.body ?? '', /v2\.require_policy_mutation\(/, writer);
  }
  assert.match(latestDefinition(files, 'revoke_authorized')?.body ?? '', /'command' = ANY\(m\.privileges\)/);
  assert.match(latestDefinition(files, 'authorize_revocation')?.body ?? '', /v2\.revoke_authorized\(/);
  // An explain binding is a preview and can never become a receipt.
  assert.doesNotMatch(allow.text, /explain/i, allow.file);
  assert.deepEqual([...new Set(rows.map(row => row.kind))].sort(), ['attempt', 'command', 'invocation', 'legacy_attempt', 'read']);
});

await test('D-34 the parser sees a dropped or duplicated operation', () => {
  const files = migrationFiles();
  const dropped = files.map(([name, text]) => [name, text.replace("'effect.preplan_read', 'effect.reconcile') THEN", "'effect.preplan_read', 'effect.unknown') THEN")] as const);
  const operations = receiptOperations(dropped).rows.map(row => row.operation);
  assert.equal(operations.filter(operation => operation === 'effect.reconcile').length, 1);
  assert.equal(operations.includes('effect.unknown'), true);
  const duplicated = files.map(([name, text]) => [name, text.replace("WHEN operation = 'agent.use' THEN 'dispatch'",
    "WHEN operation IN ('agent.use', 'goal.read') THEN 'dispatch'")] as const);
  assert.equal(receiptOperations(duplicated).rows.filter(row => row.operation === 'goal.read').length, 2);
});

await test('G4S3-F-04 policy_operation pins action, privilege, kinds and shared read of every caller-grant operation', () => {
  const files = migrationFiles();
  const body = latestDefinition(files, 'policy_operation')?.body ?? assert.fail('policy_operation is not defined');
  const sql = Array.from(body.matchAll(/\('([a-z_.-]+)', '([a-z_]+)', '([a-z_]+)', ARRAY\[([^\]]*)\], (true|false)\)/g),
    match => [match[1], match[2], match[3], Array.from((match[4] ?? '').matchAll(/'([a-z_]+)'/g), kind => kind[1]), match[5] === 'true']);
  const facts = (rows: readonly (typeof TELEGRAM_CALLBACK_REGISTRY)[number][]) => rows.filter(row => row.grantSubject === 'caller')
    .map(row => [row.operationId, row.action, row.privilege, [...row.resourceKinds], row.sharedRead]);
  // #356: SQL holds the facts of every versioned registry. Each earlier row is unchanged; the callback registry only appends.
  assert.deepEqual(sql, facts(TELEGRAM_CALLBACK_REGISTRY));
  assert.deepEqual(sql.slice(0, facts(OPERATION_REGISTRY).length), facts(OPERATION_REGISTRY));
  const callerGrants = latestDefinition(files, 'policy_caller_grants')?.body ?? '';
  assert.match(callerGrants, /operation_id text\)/);
  assert.match(callerGrants, /v2\.binding\(o\.privilege\)/);
  assert.doesNotMatch(callerGrants, /\bprivilege text\b/);
});

void test('#415 G5 publication writer shares the Goal row and bounds its lock wait', () => {
  const sql = readFileSync(new URL('../../migrations/0077_g5_dml_authority.sql', import.meta.url), 'utf8');
  const start = sql.indexOf('CREATE FUNCTION v2.lock_g5_publication(');
  const body = sql.slice(start, sql.indexOf('REVOKE ALL ON FUNCTION v2.lock_g5_publication', start));
  assert.ok(start >= 0 && body.includes("SET lock_timeout='10s'"));
  const [writer, reader] = body.slice(body.indexOf('IF writer THEN'), body.indexOf('END IF;', body.indexOf('IF writer THEN'))).split('ELSE');
  assert.match(writer ?? '', /FROM v2\.goal_heads[\s\S]*h\.admission_open[\s\S]*FOR SHARE;/u);
  assert.doesNotMatch(writer ?? '', /FOR UPDATE/u);
  assert.match(reader ?? '', /FROM v2\.goal_heads[\s\S]*FOR UPDATE;/u);
});
