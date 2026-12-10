import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import type { Denial, DenialJournal, RegistryDenialInput } from '../../src/persistence/journal.ts';
import { migrations, scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { fixtureDeployment } from '../integration/pg-fixture.ts';
import { authenticate, gogo, organization } from '../contracts/fixtures.ts';

// A-06 (Refs #15) offline oracles: v1 journal bytes, the signed 0033 file and the normal manifest tail. The registry
// kinds are exercised only when the build lists 0034; at base 4854514 those cases are skipped with a named reason.
const A06_MIGRATION = '0034_brain_registry_recovery.sql';
const candidateBuild = (migrations as readonly string[]).includes(A06_MIGRATION);
const baseSkip = candidateBuild ? false : `base 4854514 has no ${A06_MIGRATION}; registry journal kinds are NOT RUN at base`;
const SIGNED_0033 = '518ec3e762a9db00b59cb7a88b8ca3f8721dcf6279307b6f0319daa32d6d8277';
const key = Buffer.alloc(32, 7);

// Captured at 4854514 with key 0x07*32: one revoke_grant and one tombstone_document entry, then the signed witness.
const GOLDEN_LOG = '{"version":1,"sequence":1,"previous":"0000000000000000000000000000000000000000000000000000000000000000",'
  + '"denial":{"commandId":"a06-golden-revoke","scope":{"version":1,"kind":"organization","organizationId":"gogo-labs"},'
  + '"targetId":"company-read","kind":"revoke_grant"},"hash":"c86513895a691f9de02c3dee83c187262ed4a2fde0f38bdd01d86bbc2f3a9110"}\n'
  + '{"version":1,"sequence":2,"previous":"c86513895a691f9de02c3dee83c187262ed4a2fde0f38bdd01d86bbc2f3a9110",'
  + '"denial":{"commandId":"a06-golden-erase","scope":{"version":1,"kind":"organization","organizationId":"gogo-labs",'
  + '"workspaceId":"engineering","productId":"gogo"},"targetId":"document","kind":"tombstone_document","brainId":"brain"},'
  + '"hash":"07a1a1a235ea6edf029e552eee45ea5e313645b386901239f0b713fd2882dd3c"}\n';
const GOLDEN_LOG_SHA256 = 'c96e77575b4b592e139292e62732a339dd4d902ae49e2e834e3c3497bad1d80f';
const GOLDEN_HEAD = { sequence: 2, hash: '07a1a1a235ea6edf029e552eee45ea5e313645b386901239f0b713fd2882dd3c' };
const GOLDEN_WITNESS = JSON.stringify({ ...GOLDEN_HEAD, signature: '379b6fbcb52ff6bca831d4d70539f3edc3ef94abedc6609051c5e6bda22b0d74' });
const goldenDenials: Denial[] = [
  { kind: 'revoke_grant', scope: organization, targetId: 'company-read', commandId: 'a06-golden-revoke' },
  { kind: 'tombstone_document', scope: gogo, brainId: 'brain', targetId: 'document', commandId: 'a06-golden-erase' },
];

async function custody() {
  const directory = await mkdtemp(join(tmpdir(), 'v2-a06-journal-'));
  await mkdir(join(directory, 'witness'), { mode: 0o700 });
  return { directory, witness: join(directory, 'witness', 'head.json'),
    cleanup: () => rm(directory, { recursive: true, force: true }) };
}
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

void describe('A-06 v1 journal and signed ledger stay byte-stable', () => {
  void it('a v1 log written at base still verifies, and new v1 appends reproduce the same bytes', async () => {
    const stored = await custody();
    try {
      await writeFile(join(stored.directory, 'denials.jsonl'), GOLDEN_LOG, { mode: 0o600 });
      await writeFile(stored.witness, GOLDEN_WITNESS, { mode: 0o600 });
      const { entries, head } = await new FileDenialJournal(stored.directory, stored.witness, key).read();
      assert.deepEqual(head, GOLDEN_HEAD);
      assert.deepEqual(entries.map(entry => entry.denial), goldenDenials);
    } finally { await stored.cleanup(); }
    const fresh = await custody();
    try {
      const journal = new FileDenialJournal(fresh.directory, fresh.witness, key);
      await journal.initialize();
      for (const denial of goldenDenials) await journal.append(denial);
      const log = await readFile(join(fresh.directory, 'denials.jsonl'), 'utf8');
      assert.equal(sha256(log), GOLDEN_LOG_SHA256);
      assert.equal(await readFile(fresh.witness, 'utf8'), GOLDEN_WITNESS);
    } finally { await fresh.cleanup(); }
  });

  void it('a tampered v1 entry still fails closed', async () => {
    const stored = await custody();
    try {
      await writeFile(join(stored.directory, 'denials.jsonl'), GOLDEN_LOG.replace('"company-read"', '"company-export"'));
      await writeFile(stored.witness, GOLDEN_WITNESS);
      await assert.rejects(new FileDenialJournal(stored.directory, stored.witness, key).read(), /journal_integrity_error/);
    } finally { await stored.cleanup(); }
  });

  void it('0033 keeps its signed SHA-256 and the normal manifest tail is the approved order', async () => {
    const bytes = await readFile(new URL('../../migrations/0033_brain_provider_bindings.sql', import.meta.url));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), SIGNED_0033);
    const tail = ['0026_policy.sql', '0028_policy_facts.sql', '0029_command_policy.sql', '0030_notice_openrouter.sql',
      '0031_brain_turn_records.sql', '0032_brain_snapshots.sql', '0033_brain_provider_bindings.sql',
      ...candidateBuild ? [A06_MIGRATION, '0035_brain_credential_issuance.sql', '0036_brain_consume_peer_binding.sql',
        '0037_brain_claim_peer_binding.sql', '0038_goal_evidence_bindings.sql',
        '0039_company_goal_evidence.sql', '0040_v1_import_history.sql', '0041_v1_import_history_write.sql',
        '0042_v1_import_receipt_guard.sql', '0043_v1_import_write_guard.sql', '0044_g5_execution_recovery.sql',
        '0045_scheduler_claims.sql', '0046_company_finance_totals.sql', '0047_handoff_reassignment.sql',
        '0048_skill_versions.sql', '0049_g5_owner_key_pin.sql', '0050_g5_owner_key_pin_rls.sql', '0051_g5_owner_approval.sql',
        '0052_telegram_open_recovery.sql', '0053_telegram_binding.sql', '0054_g5_worker_key_pin.sql',
        '0055_g5_attempt_cancellation.sql', '0056_scheduler_claim_expiry.sql', '0057_scheduler_claim_lifecycle.sql', '0058_scheduler_claim_supersession.sql', '0059_scheduler_claim_completion.sql', '0060_g5_readback_authority.sql', '0061_pilot_planner_turns.sql', '0062_pilot_critic_turns.sql', '0063_g5_planning_window_readback.sql', '0064_request_identity.sql', '0065_run_checkpoints.sql', '0066_checkpoint_read_scope.sql', '0067_goal_authorization_wait.sql', '0068_run_renewal.sql', '0069_scheduler_claim_successions.sql', '0070_budget_window_continuity.sql',
        '0071_command_id_conflicts.sql', '0072_g5_logical_publish_effects.sql', '0073_pilot_reasoning_attempts.sql', '0074_pilot_critic_prestart_retry.sql', '0075_builder_usage_receipts.sql', '0076_builder_usage_record_link.sql',
        '0077_g5_dml_authority.sql', '0078_pilot_reasoning_generations.sql', '0079_g5_verification_receipts.sql',
        '0080_g5_publish_rebase.sql', '0081_g5_publish_verification.sql'] : []];
    // Issue #424: pin the approved history through 0081; later migrations append after it without editing this test.
    const pinnedEnd = candidateBuild ? migrations.indexOf('0081_g5_publish_verification.sql') + 1 : migrations.length;
    assert.deepEqual(migrations.slice(pinnedEnd - tail.length, pinnedEnd), tail);
    assert.equal(pinnedEnd, candidateBuild ? 79 : 31);
    assert.equal((migrations as readonly string[]).includes('0027_policy_recovery.sql'), false);
  });

  void it('0034 keeps normal migration distinct from restore and binds each trigger to one row type', async () => {
    const sql = await readFile(new URL('../../migrations/0034_brain_registry_recovery.sql', import.meta.url), 'utf8');
    assert.doesNotMatch(sql,
      /^UPDATE v2\.recovery_gate SET is_open=false, restore_required=true WHERE singleton;$/m,
      'normal migration must not assert a restore boundary');
    assert.match(sql, /CREATE FUNCTION v2\.guard_brain_route_tombstone\(\) RETURNS trigger/);
    assert.match(sql, /CREATE FUNCTION v2\.guard_brain_credential_tombstone\(\) RETURNS trigger/);
    assert.doesNotMatch(sql, /TG_TABLE_NAME|guard_brain_registry_tombstone/,
      'one polymorphic trigger must not resolve fields from two table row types');
    assert.match(sql, /guard_brain_route_tombstone[\s\S]*?NEW\.generation[\s\S]*?RETURN NEW;/);
    assert.match(sql, /guard_brain_credential_tombstone[\s\S]*?NEW\.principal_id[\s\S]*?RETURN NEW;/);
  });
});

// The candidate's journal helpers (Sol, journal.ts): `registryDenial(input)` derives the command ID from the registry
// namespace and the idempotency key and seals `commandDigest` over the whole body.
type RegistryJournalModule = { registryDenial: (input: Record<string, unknown>) => Denial & Record<string, unknown> };
async function registryJournal(): Promise<RegistryJournalModule> {
  const loaded = await import('../../src/persistence/journal.ts') as unknown as Record<string, unknown>;
  if (typeof loaded.registryDenial !== 'function') {
    assert.fail(`build lists ${A06_MIGRATION} but journal.ts does not export registryDenial; align this oracle with the shipped helper`);
  }
  return loaded as unknown as RegistryJournalModule;
}
const route = { kind: 'revoke_brain_route_generation', scope: gogo, environmentId: 'dev-fixture',
  callerScopeId: scopeKey(gogo), brainScopeId: scopeKey(organization), brainId: 'brain', generation: 1,
  expectedStatus: 'active', idempotencyKey: 'a06-route', eventId: '00000000-0000-4a06-8000-000000000001',
  requester: { actorId: 'gogo-member', principalId: 'gogo-member' }, correlationId: 'a06-route', reason: 'grant_revoked' };
const credential = { ...route, kind: 'revoke_brain_principal_credential', expectedStatus: undefined,
  idempotencyKey: 'a06-credential', eventId: '00000000-0000-4a06-8000-000000000002', correlationId: 'a06-credential',
  principalId: 'gogo-admission', actorId: 'gogo-admission', expectedEpoch: 0,
  grant: { grantId: 'a06-peer-brain-read', revision: 1, revokeEpoch: 0 } };
delete (credential as Record<string, unknown>).expectedStatus;

void it('RegistryRecovery.apply rejects sealed denials before any journal or writer access', { skip: baseSkip }, async t => {
  const { PrincipalBroker, RegistryRecovery } = await import('../../src/persistence/policy.ts');
  const { registryDenial } = await import('../../src/persistence/journal.ts');
  const owner = authenticate('owner');
  const unusedPool = (label: string): ConnectionPool => ({
    connect: () => assert.fail(label + ' must not connect'),
    end: () => Promise.resolve(),
  });
  const journal: DenialJournal = {
    head: () => assert.fail('must not read the journal head'),
    read: () => assert.fail('must not read the journal'),
    append: () => assert.fail('must not append a denial'),
  };
  const principals = new PrincipalBroker(unusedPool('app'), journal, fixtureDeployment,
    () => assert.fail('must not verify another credential'));
  const registry = new RegistryRecovery(principals, new Recovery(unusedPool('recovery'), journal),
    unusedPool('route writer'), unusedPool('credential writer'));
  const requester = owner.principal.subject;
  const requests = [
    { ...route, kind: 'revoke_brain_route_generation', expectedStatus: 'active', requester },
    { ...credential, kind: 'revoke_brain_principal_credential', requester },
  ] satisfies RegistryDenialInput[];
  for (const request of requests) await t.test(request.kind, async () => {
    const sealed = registryDenial(request);
    await assert.rejects(registry.apply(owner, sealed), { name: 'ZodError' });
  });
});

void describe('A-06 registry kinds share the denial journal (candidate only)', { skip: baseSkip }, () => {
  void it('route and credential revokes chain with v1 kinds in one HMAC sequence and survive a re-read', async () => {
    const { registryDenial } = await registryJournal();
    const store = await custody();
    try {
      const journal = new FileDenialJournal(store.directory, store.witness, key);
      await journal.initialize();
      const routeDenial = registryDenial(route);
      const credentialDenial = registryDenial(credential);
      await journal.append(goldenDenials[0]!);
      await journal.append(routeDenial);
      await journal.append(credentialDenial);
      await journal.append(goldenDenials[1]!);
      const { entries, head } = await new FileDenialJournal(store.directory, store.witness, key).read();
      assert.deepEqual(entries.map(entry => [entry.sequence, entry.denial.kind]), [[1, 'revoke_grant'],
        [2, 'revoke_brain_route_generation'], [3, 'revoke_brain_principal_credential'], [4, 'tombstone_document']]);
      assert.equal(head.sequence, 4);
      assert.equal((credentialDenial as Record<string, unknown>).markerEpoch, 1, 'marker is expected epoch + 1');
      // Retrying the same key and body is idempotent; the same key with another target conflicts.
      assert.equal((await journal.append(routeDenial)).sequence, 2);
      await assert.rejects(journal.append(registryDenial({ ...route, generation: 2 })), /denial_command_conflict/);
      await assert.rejects(journal.append(registryDenial({ ...credential, principalId: 'gogo-member', actorId: 'gogo-member' })),
        /denial_command_conflict/);
    } finally { await store.cleanup(); }
  });

  void it('command ID is bound to (environment, caller scope, key); digest binds target, CAS and requester', async () => {
    const { registryDenial } = await registryJournal();
    const base = registryDenial(route);
    assert.equal(registryDenial({ ...route, eventId: route.eventId }).commandId, base.commandId);
    assert.notEqual(registryDenial({ ...route, environmentId: 'other-env' }).commandId, base.commandId);
    assert.notEqual(registryDenial({ ...route, idempotencyKey: 'a06-other' }).commandId, base.commandId);
    for (const change of [{ generation: 2 }, { expectedStatus: 'staged' }, { brainId: 'other-brain' },
      { requester: { actorId: 'company-admin', principalId: 'company-admin' } }, { reason: 'other_reason' }]) {
      const changed = registryDenial({ ...route, ...change });
      assert.equal(changed.commandId, base.commandId);
      assert.notEqual(changed.commandDigest, base.commandDigest, JSON.stringify(change));
    }
    const target = registryDenial(credential);
    assert.notEqual(registryDenial({ ...credential, expectedEpoch: 1 }).commandDigest, target.commandDigest);
    assert.notDeepEqual((target as Record<string, unknown>).requester, { actorId: credential.actorId, principalId: credential.principalId },
      'requester and target principal stay distinct');
  });

  void it('a tampered registry entry fails HMAC verification', async () => {
    const { registryDenial } = await registryJournal();
    const store = await custody();
    try {
      const journal = new FileDenialJournal(store.directory, store.witness, key);
      await journal.initialize();
      await journal.append(registryDenial(credential));
      const log = join(store.directory, 'denials.jsonl');
      await writeFile(log, (await readFile(log, 'utf8')).replace('"gogo-admission"', '"gogo-member"'));
      await assert.rejects(journal.read(), /journal_integrity_error/);
    } finally { await store.cleanup(); }
  });
});
