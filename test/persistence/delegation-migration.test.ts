// #246 B1a: offline guards on the delegation migration and the optional issuer login. The PostgreSQL behaviour is
// proven in the publication slots; these checks fail on the host when the narrow shape drifts.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { migrationRegistry } from '../../src/persistence/postgres.ts';

const name = '0102_delegation_envelope.sql';
const read = (path: string) => readFile(new URL('../../' + path, import.meta.url), 'utf8');
const code = (sql: string) => sql.replace(/--[^\n]*/gu, '');

void test('#246 migration 0102 is the pinned registry head with the three delegation tables under FORCE RLS', async () => {
  const sql = code(await read('migrations/' + name));
  assert.equal(migrationRegistry.migrations.at(-1), name);
  assert.ok(migrationRegistry.cuts.at(-1)?.manifest.has(name));
  for (const table of ['delegation_envelopes', 'delegation_reservations', 'delegation_issuances']) {
    assert.match(sql, new RegExp(String.raw`CREATE TABLE v2\.${table} \(`, 'u'), table);
    assert.match(sql, new RegExp(String.raw`ALTER TABLE v2\.${table} FORCE ROW LEVEL SECURITY`, 'u'), table);
  }
  assert.match(sql, /PRIMARY KEY \(environment_id, logical_run_id, window_purpose, generation\)/u);
});

void test('#246 g5_delegation_issuer gets EXECUTE and scoped reads only, never writes, BYPASSRLS or runtime admin', async () => {
  const sql = code(await read('migrations/' + name));
  const functions = [...sql.matchAll(/CREATE FUNCTION (v2\.[a-z_]+)\(/gu)].map(match => match[1]!);
  assert.ok(functions.length >= 5, 'delegation functions');
  for (const fn of functions) assert.match(sql, new RegExp(String.raw`REVOKE ALL ON FUNCTION ${fn.replace('.', '\\.')}\(`, 'u'), fn);
  for (const issuerEntry of ['v2.reserve_delegation', 'v2.delegation_issue_context', 'v2.issue_delegated_leaves']) {
    assert.ok(functions.includes(issuerEntry), issuerEntry);
  }
  assert.equal((sql.match(/IF session_user IS DISTINCT FROM 'g5_delegation_issuer' THEN/gu) ?? []).length, 1);
  assert.equal((sql.match(/IF session_user IS DISTINCT FROM 'g5_delegation_attestor' THEN/gu) ?? []).length, 2);
  const issuerGrants = [...sql.matchAll(/GRANT ([^;]+?) TO ([^;]*g5_delegation_issuer[^;]*);/gu)].map(match => match[1]!.trim());
  assert.ok(issuerGrants.length > 0);
  for (const grant of issuerGrants) {
    assert.match(grant, /^(?:USAGE ON SCHEMA v2|EXECUTE ON FUNCTION [^;]+|SELECT ON [^;]+)$/u, grant);
    assert.doesNotMatch(grant, /\b(?:INSERT|UPDATE|DELETE|TRUNCATE|ALL)\b|v2_runtime_admin|v2_owner|v2_app|v2_policy/u, grant);
  }
  // The Owner-attested entries never reach the issuer login: it must not enroll or revoke its own authority.
  for (const fn of ['v2.enroll_delegation_envelope', 'v2.revoke_delegation_envelope']) {
    for (const grant of issuerGrants) assert.equal(grant.includes(fn), false, fn);
  }
  assert.doesNotMatch(sql, /BYPASSRLS|CREATE ROLE|ALTER ROLE/u);
  // Stock grant functions stay untouched; revoke and a successor enrollment retire leaves by epoch bumps.
  assert.doesNotMatch(sql, /FUNCTION v2\.(?:live_grant|control_grant|policy_caller_grants|g5_verifier_grant_live|issue_root_grant|record_g5_verification|delegate_grant)\(/u);
  assert.match(sql, /UPDATE v2\.grant_epochs e SET revoke_epoch = e\.revoke_epoch \+ 1/u);
});

void test('#246 F-08: no trigger on scheduler_claims or leases, so no claim or lease writer touches grant_epochs', async () => {
  const sql = code(await read('migrations/' + name));
  assert.doesNotMatch(sql, /CREATE TRIGGER [a-z_]+ [A-Z ]+ ON v2\.(?:scheduler_claims|leases)\b/u);
  assert.doesNotMatch(sql, /FUNCTION v2\.delegation_claim_changed\(/u);
  // The consumer check is the only app-facing entry and it writes nothing.
  assert.match(sql, /GRANT EXECUTE ON FUNCTION v2\.delegated_usage_check\(text, jsonb, text\) TO v2_app;/u);
  const consumer = sql.slice(sql.indexOf('CREATE FUNCTION v2.delegated_usage_check('), sql.indexOf('GRANT EXECUTE ON FUNCTION v2.delegated_usage_check('));
  assert.doesNotMatch(consumer, /\b(?:INSERT INTO|UPDATE v2|DELETE FROM|FOR UPDATE|FOR SHARE)\b/u);
});

void test('#246 F-09/F-10: a recovery-gate close bumps the kill fence and every deadline reads clock_timestamp()', async () => {
  const sql = code(await read('migrations/' + name));
  assert.match(sql, /AFTER UPDATE ON v2\.recovery_gate\s+FOR EACH ROW WHEN \(OLD\.is_open AND NOT NEW\.is_open\)/u);
  assert.match(sql, /UPDATE v2\.delegation_kill_fence SET epoch = epoch \+ 1/u);
  assert.doesNotMatch(sql, /statement_timestamp\(\)|\bnow\(\)/u);
});

void test('#246 bootstrap admits the optional delegation issuer login with no group membership', async () => {
  const sql = await read('deploy/g5/bootstrap.sql');
  assert.match(sql, /'\{"g5_delegation_issuer":\[\]\}'::jsonb/u);
  assert.match(sql, /GRANT CONNECT ON DATABASE %I TO g5_delegation_issuer/u);
  assert.doesNotMatch(sql, /"g5_delegation_issuer":\["/u);
});
