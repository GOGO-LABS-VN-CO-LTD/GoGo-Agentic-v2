// #246 B1a: offline guards on the delegation migration and the optional issuer login. The PostgreSQL behaviour is
// proven in the publication slots; these checks fail on the host when the narrow shape drifts.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { migrationRegistry } from '../../src/persistence/postgres.ts';

const name = '0102_delegation_envelope.sql';
const read = (path: string) => readFile(new URL('../../' + path, import.meta.url), 'utf8');
const code = (sql: string) => sql.replace(/--[^\n]*/gu, '');

void test('#246 migration 0102 is pinned in the registry with the three delegation tables under FORCE RLS', async () => {
  const sql = code(await read('migrations/' + name));
  // B3 appends 0108 after it; 0102 keeps its own pinned cut.
  assert.ok(migrationRegistry.migrations.includes(name));
  assert.ok(migrationRegistry.cuts.some(cut => cut.names.at(-1) === name && cut.manifest.has(name)));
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

// #246 B3: offline guards on 0108 (verification leaf, delegated ingest, publish guard branch).
const b3 = '0108_delegation_verification.sql';
const functionBody = (sql: string, fn: string) => {
  const start = sql.indexOf('FUNCTION ' + fn + '(');
  assert.ok(start >= 0, fn);
  const open = sql.indexOf('$$', start);
  return { header: sql.slice(start, open), body: sql.slice(open + 2, sql.indexOf('$$', open + 2)) };
};

void test('#246/B3 migration 0108 is pinned in the registry and leaves stock grant and Owner verification functions alone', async () => {
  const sql = code(await read('migrations/' + b3));
  // Later migrations (0110) append after it; 0108 keeps its own pinned cut.
  assert.ok(migrationRegistry.migrations.includes(b3));
  assert.ok(migrationRegistry.cuts.some(cut => cut.names.at(-1) === b3 && cut.manifest.has(b3)));
  assert.doesNotMatch(sql, /FUNCTION v2\.(?:live_grant|control_grant|policy_caller_grants|g5_verifier_grant_live|issue_root_grant|record_g5_verification|delegate_grant|issue_delegated_leaves|delegated_usage_check|reserve_delegation)\(/u);
  assert.doesNotMatch(sql, /BYPASSRLS|CREATE ROLE|ALTER ROLE/u);
  assert.doesNotMatch(sql, /CREATE TRIGGER [a-z_]+ [A-Z ]+ ON v2\.(?:scheduler_claims|leases)\b/u);
  assert.doesNotMatch(sql, /statement_timestamp\(\)|\bnow\(\)/u);
  // The verification leaf is a second issuance kind; builder metering still reads builder-usage rows only.
  assert.match(sql, /CHECK \(kind IN \('builder-usage', 'verification'\)\)/u);
});

void test('#246/B3 0108 keeps the Owner-signed publish predicate verbatim and only adds the delegated verifier branch', async () => {
  const owner = functionBody(code(await read('migrations/0084_g5_verifier_authority.sql')), 'v2.g5_publish_verified');
  const next = functionBody(code(await read('migrations/' + b3)), 'v2.g5_publish_verified');
  const ownerReceipt = 'v2.g5_verifier_grant_live(r.scope_id,r.task_id,r.body,v2.setting(\'environment\'),v2.setting(\'policy\'))';
  assert.ok(owner.body.includes(ownerReceipt));
  const replaced = owner.body.replace(ownerReceipt, '(' + ownerReceipt
    + '\n            OR v2.g5_delegated_verification_live(r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.body,r.signed_claims,r.key_digest))');
  assert.equal(next.body, replaced);
  // Same signature and attributes: invoker rights, VOLATILE, pinned search_path. CREATE OR REPLACE keeps the grants.
  assert.equal(next.header.replace(/^FUNCTION/u, ''), owner.header.replace(/^FUNCTION/u, ''));
  assert.doesNotMatch(next.header, /SECURITY DEFINER/u);
});

void test('#246/B3 verification leaf, ingest and guard helper are reachable only by their own logins', async () => {
  const sql = code(await read('migrations/' + b3));
  const functions = [...sql.matchAll(/CREATE (?:OR REPLACE )?FUNCTION (v2\.[a-z_]+)\(/gu)].map(match => match[1]!);
  for (const fn of functions) assert.match(sql, new RegExp(String.raw`REVOKE ALL ON FUNCTION ${fn.replace('.', '\\.')}\(`, 'u'), fn);
  const grants = [...sql.matchAll(/GRANT EXECUTE ON FUNCTION ([^;]+?) TO ([^;]+);/gu)].map(match => [match[1]!, match[2]!.trim()] as const);
  const granted = (fn: string) => grants.filter(([list]) => list.includes(fn)).map(([, to]) => to).sort();
  assert.deepEqual(granted('v2.issue_delegated_verification('), ['g5_delegation_attestor']);
  assert.deepEqual(granted('v2.delegation_verification_context('), ['g5_delegation_issuer']);
  assert.deepEqual(granted('v2.record_delegated_verification('), ['g5_check_ingest']);
  assert.deepEqual(granted('v2.g5_delegated_verification_live('), ['v2_app']);
  // Only the ingest login's definer entry writes a delegated receipt, and only with a stored verifier pin.
  const ingest = functionBody(sql, 'v2.record_delegated_verification');
  assert.match(ingest.header, /SECURITY DEFINER/u);
  assert.match(ingest.body, /session_user = 'g5_check_ingest'/u);
  assert.match(ingest.body, /INSERT INTO v2\.g5_verification_receipts/u);
  const live = functionBody(sql, 'v2.g5_delegated_verification_live');
  assert.doesNotMatch(live.body, /\b(?:INSERT INTO|UPDATE v2|DELETE FROM|FOR UPDATE|FOR SHARE)\b/u);
});

void test('#246/B3 r1 delegated receipts need the verified-stop prepared SHA and the current claim at every use', async () => {
  const sql = code(await read('migrations/' + b3));
  // The guard's delegated branch is exactly the problem check, so ingest and every publish evaluate the same facts.
  const live = functionBody(sql, 'v2.g5_delegated_verification_live');
  assert.match(live.body, /^\s*SELECT v2\.g5_delegated_verification_problem\([^;]*\) IS NULL\s*$/u);
  const facts = functionBody(sql, 'v2.g5_delegated_verification_problem');
  assert.doesNotMatch(facts.body, /\b(?:INSERT INTO|UPDATE v2|DELETE FROM|FOR UPDATE|FOR SHARE)\b/u);
  // F-02/F-03: the leaf's current claim and lease epoch, its verified stop, and the delivery prepared at the checked SHA.
  for (const fact of [/FROM v2\.scheduler_claims x/u, /= \(i\.scope_id, i\.goal_id, i\.plan_id, i\.task_id, i\.claim_request_id\)/u,
    /c\.lease_epoch IS DISTINCT FROM i\.lease_epoch/u, /c\.run_id IS DISTINCT FROM target_run/u,
    /c\.verified_stop_digest IS NULL THEN RETURN 'not_stopped'/u,
    /l\.state IS DISTINCT FROM 'released' OR NOT l\.launch_started\s+OR l\.launch_intent IS DISTINCT FROM c\.attempt_id/u,
    /FROM v2\.delivery_attempts d/u, /d\.body->>'sha' = check_body->>'exactRevision'\) THEN\s+RETURN 'not_prepared'/u]) {
    assert.match(facts.body, fact);
  }
  // Without the delegation opt-in (no B3 ingest grant) the delegated branch is false.
  assert.match(facts.body, /has_function_privilege\('g5_check_ingest', 'v2\.record_delegated_verification\(jsonb,jsonb\)', 'EXECUTE'\)/u);
  // The ingest records only through that predicate, not the issue-time state that requires a held lease.
  const ingest = functionBody(sql, 'v2.record_delegated_verification');
  assert.doesNotMatch(ingest.body, /delegation_leaf_state/u);
  assert.match(ingest.body, /v_problem := v2\.g5_delegated_verification_problem\(/u);
});

void test('#246/B3 bootstrap grants the B3 entries only under the delegation opt-in', async () => {
  const sql = await read('deploy/g5/bootstrap.sql');
  assert.match(sql, /to_regprocedure\('v2\.issue_delegated_verification\(jsonb,text,jsonb,jsonb\)'\) IS NOT NULL/u);
  assert.match(sql, /GRANT EXECUTE ON FUNCTION v2\.record_delegated_verification\(jsonb,jsonb\) TO g5_check_ingest/u);
});
