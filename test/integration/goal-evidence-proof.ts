import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { bindExistingGoalArtifact, goalArtifactCollector, registerGoalArtifact } from '../../src/context/artifacts.ts';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { Origin, ScopedEvidence } from '../../src/context/collection.ts';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import type { GrantRef } from '../../src/contracts/expansion.ts';
import { ApprovalSchema, EventSchema } from '../../src/contracts/domain.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { EvidenceRef } from '../../src/contracts/scope.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { Checkpoint, ContentMetadata } from '../../src/reasoning/checkpoint.ts';
import { EMPTY_SCRATCH, GRAPH_VERSION } from '../../src/reasoning/graph.ts';
import { migrateReasoningContent } from '../../src/reasoning/migrate.ts';
import { epoch, grant, organization, session, worker } from '../contracts/fixtures.ts';
import { ReasoningStore } from '../../src/reasoning/store.ts';
import { fixtureBroker, fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';
import { reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';

const future = '2999-01-01T00:00:00Z';

export async function goalEvidenceProofCases(t: TestContext, db: ConnectionPool, app: ConnectionPool, journal: DenialAuthority,
  bindings: Awaited<ReturnType<typeof seedReasoningScope>>) {
  const broker = fixtureBroker(app, journal);
  const gate = new PolicyGate(new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('verified fixture context')));
  const companyOwner = createTrustedAdapter(() => session(
    { principalId: 'f02-company-owner', actorId: 'f02-company-actor' }, organization, 'owner'))(null);
  await provision(db, async sql => {
    const { principal } = companyOwner;
    await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$3,$4,$5,ARRAY['reason'],ARRAY['read'])`,
    [scopeKey(organization), principal.subject.principalId, principal.subject.actorId, principal.role, epoch]);
    await seedFixtureIdentity(sql, companyOwner);
  });

  async function fixture(it: TestContext, name: string) {
    const id = 'f02-' + name;
    const f = await reasoningFixture(db, broker, bindings, id, { approved: true, legacyManifest: 'verified' });
    const turn = await f.begin();
    it.after(f.retireClaim);
    const originByItem = new Map<string, Origin>([[canonicalDigest(f.input), f.origin]]);
    const readGrants = new Map<string, GrantRef>();
    let replacementBytes: Buffer | undefined;
    let beforeBackfill: (() => Promise<void>) | undefined;
    const collector = goalArtifactCollector(broker, async (keyId, ciphertext, binding) =>
      replacementBytes && canonicalDigest(binding.reference) === canonicalDigest(f.input.ref)
        ? replacementBytes : f.decrypt(keyId, ciphertext, binding), {
      purposes: { read: 'reason', export: 'verify' }, receipt: () => {},
      policy: { gate, grant: (_context, request) => Promise.resolve(readGrants.get(request.resource.resourceId)) },
      recovery: { pool: db, origin: async (_context, _path, item) => {
        await beforeBackfill?.();
        return originByItem.get(canonicalDigest(item));
      } },
    });
    const store = new ReasoningStore(broker, f.workerContext, collector, f.encryption, f.artifact.keyId, f.commands);
    const read = (refs: readonly ScopedEvidence[] = [f.input], checkpoint?: EvidenceRef) =>
      collector.use(f.workerContext, f.path, refs, 'citation', it.signal, provenanceManifest, checkpoint);
    const resume = (ref: EvidenceRef) => store.readCheckpoint(f.path, ref, it.signal);
    const bindingKey = (item: ScopedEvidence) => [...f.keys, scopeKey(item.scope), item.brain, item.ref.evidenceId, item.ref.revision];
    const binding = `FROM v2.goal_evidence_bindings
      WHERE (scope_id,goal_id,artifact_scope_id,brain_id,evidence_id,revision)=($1,$2,$3,$4,$5,$6)`;
    const count = (item: ScopedEvidence) => withConnection(db, async sql =>
      (await sql.query(`SELECT 1 ${binding}`, bindingKey(item))).rowCount);
    const remove = async (...items: ScopedEvidence[]) => {
      for (const item of items) {
        assert.equal((await withConnection(db, sql => sql.query(`DELETE ${binding}`, bindingKey(item)))).rowCount, 1);
        assert.equal(await count(item), 0);
      }
    };
    const expectRead = async <T>(operation: () => Promise<T>, expected: T, ...items: ScopedEvidence[]) => {
      assert.deepEqual(await operation(), expected);
      assert.deepEqual(await operation(), expected);
      for (const item of items) assert.equal(await count(item), 1);
    };
    const expectDenied = async (operation: () => Promise<unknown>, error: RegExp, ...items: ScopedEvidence[]) => {
      await assert.rejects(operation, error);
      for (const item of items) assert.equal(await count(item), 0);
    };

    const documentKey = (item: ScopedEvidence) => [scopeKey(item.scope), item.brain,
      item === f.input ? f.artifact.documents[0]!.document.documentId : item.brain + '-document'];
    const bumpAcl = (item: ScopedEvidence, allow: boolean) => provision(db, async sql => {
      await sql.query('UPDATE v2.documents SET acl_revision=acl_revision+1 WHERE (scope_id,brain_id,document_id)=($1,$2,$3)', documentKey(item));
      if (allow) {
        await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,2,true)',
          [...documentKey(item), scopeKey(f.scope), worker.principalId, worker.actorId]);
      }
    });

    const allowRead = async (sql: Parameters<typeof storeGrant>[0], item: ScopedEvidence, issuer = f.ownerContext) => {
      const entry = { ...grant(worker, { version: 1, capabilityId: item.brain, action: 'read', purpose: 'reason',
        exportAllowed: false, resource: { scope: item.scope, kind: 'brain', resourceId: item.brain } }, item.brain, f.scope),
      kind: 'direct' as const, grantor: issuer.principal.subject, expiresAt: future };
      await storeGrant(sql, entry, issuer);
      readGrants.set(item.brain, { grantId: entry.grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch });
    };
    await provision(db, async sql => {
      await allowRead(sql, f.input);
      await registerGoalArtifact(sql, f.path, f.input, f.origin);
    });

    const extra = async (label: string, company = false) => {
      const scope = company ? organization : f.scope;
      const brain = id + '-' + label;
      const bytes = Buffer.from('Evidence for ' + brain);
      const ref = { evidenceId: label, revision: 1, digest: sha256(bytes) };
      const item = { scope, brain, ref };
      const origin: Origin = { kind: 'input', locator: label, sourceRevision: f.origin.sourceRevision };
      const source = { ...f.artifact.documents[0]!.document.source, scope, brainId: brain, sourceId: brain + '-source', digest: ref.digest };
      const document = { ...f.artifact.documents[0]!.document, scope, brainId: brain, documentId: brain + '-document',
        digest: ref.digest, source };
      const keyId = brain + '-key';
      const ciphertext = await f.encryption.seal(keyId, bytes, { scope, brainId: brain, reference: ref });
      const owner = company ? companyOwner.principal.subject : worker;
      await provision(db, async sql => {
        const key = [scopeKey(scope), brain];
        await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
          [...key, owner.principalId, keyId, { version: 1, kind: company ? 'company' : 'product', scope,
            brainId: brain, ownerPrincipalId: owner.principalId, keyId }]);
        await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [...key, source.sourceId, source.sourceRevision, source]);
        await sql.query(`INSERT INTO v2.documents
          (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
          VALUES ($1,$2,$3,$4,$5,1,1,$6,$7,1)`, [...key, document.documentId, source.sourceId, source.sourceRevision, future, document]);
        const caller = [scopeKey(f.scope), worker.principalId, worker.actorId];
        await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$4,$5,$6,1,true)', [...key, source.sourceId, ...caller]);
        await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,1,true)', [...key, document.documentId, ...caller]);
        await sql.query('INSERT INTO v2.artifacts VALUES ($1,$2,$3,1,$4,$5,$6)', [...key, ref.evidenceId, ref.digest, ciphertext, keyId]);
        await sql.query('INSERT INTO v2.artifact_documents VALUES ($1,$2,$3,1,$1,$2,$4,$5,$6,1)',
          [...key, ref.evidenceId, document.documentId, source.sourceRevision, ref.digest]);
        await allowRead(sql, item, company ? companyOwner : f.ownerContext);
      });
      originByItem.set(canonicalDigest(item), origin);
      await broker.run(f.workerContext, { purpose: 'reason', action: 'read' },
        sql => bindExistingGoalArtifact(db, sql, f.path, item, origin));
      return item;
    };

    const publish = async (options: { input?: ScopedEvidence; evidence?: ScopedEvidence[]; search?: ScopedEvidence[]; digest?: string; unpublished?: boolean; drift?: boolean } = {}) => {
      const { input = f.input, evidence = [], search, digest, unpublished } = options;
      const manifest = await read([input, ...evidence, ...(search ?? [])]);
      if (options.drift) manifest[0] = { ...manifest[0]!, provenanceDigest: sha256('Different checkpoint provenance') };
      const record = Checkpoint.parse({ version: 1, graph: GRAPH_VERSION, path: f.path, sequence: f.sequence,
        invocation: turn.invocation.invocationId, args: { ...turn.args, input, evidence },
        outcome: search
          ? { kind: 'question', scratch: EMPTY_SCRATCH, reply: { kind: 'question', citations: [input.ref],
            question: { questionId: 'f02-question', wording: 'Which option should we use?', options: [] } } }
          : { kind: 'complete', scratch: EMPTY_SCRATCH, reply: { kind: 'proposal', citations: [input.ref], summary: 'Fixture proof' } },
        receipt: null, manifest: search ? manifest.slice(0, 1 + evidence.length) : manifest,
        ...(search && { clarification: { recipient: worker, search, manifestDigest: digest ?? canonicalDigest(manifest.slice(1 + evidence.length)) } }),
      });
      assert.equal((await f.order.claim(f.anchor())).status, 'ready');
      const ref = await store.checkpoint(record, manifest);
      if (!unpublished) {
        const wait = search ? { kind: 'question' as const, reference: ref, epoch, deadline: future } : null;
        assert.equal(await f.order.finish(f.anchor(), f.path, { kind: 'reasoned', checkpoint: ref, wait }), 'complete');
      }
      return { record, ref, manifest };
    };

    const legacy = async (record: Checkpoint) => {
      // Feed the archived 0010 row through the 0011 resealer, including its decisionDigest/AAD.
      await withConnection(db, client => transaction(client, async sql => {
        const key = [...f.keys, record.sequence];
        await sql.query("DELETE FROM v2.reasoning_content WHERE (scope_id,goal_id,sequence)=($1,$2,$3) AND stage='checkpoint'", key);
        await sql.query(`UPDATE v2.reasoning_turns SET body='{}',invocation_id='legacy'
          WHERE (scope_id,goal_id,sequence)=($1,$2,$3) AND stage='checkpoint'`, key);
        await sql.query("INSERT INTO v2.reasoning_legacy_content VALUES ($1,$2,$3,'checkpoint',$4)", [...key, record]);
        await sql.query('SET LOCAL ROLE v2_owner');
        await migrateReasoningContent(sql, { encryption: f.encryption, keyId: () => f.artifact.keyId });
        await sql.query('RESET ROLE');
        const stored = (await sql.query(`SELECT body FROM v2.reasoning_turns
          WHERE (scope_id,goal_id,sequence)=($1,$2,$3) AND stage='checkpoint'`, key)).rows[0];
        assert.equal(ContentMetadata.parse(stored?.body).decisionDigest, record.clarification?.manifestDigest);
        await sql.query("DELETE FROM v2.reasoning_legacy_content WHERE (scope_id,goal_id,sequence)=($1,$2,$3) AND stage='checkpoint'", key);
      }));
    };

    const supersede = async () => {
      const path = { ...f.plan.path, planId: 'superseding-plan' };
      const plan = { ...f.plan, path, revision: f.plan.revision + 1, evidence: [], tasks: f.plan.tasks.map(task => ({
        ...task, path: { ...path, taskId: task.path.taskId }, evidence: [],
      })), planning: { ...f.plan.planning, provenance: [] } };
      await withConnection(db, client => transaction(client, async sql => {
        const digest = planDigest(plan);
        await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
          VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...f.keys, path.planId, plan.revision, digest, plan, planBytes(plan)]);
        const previous = ApprovalSchema.parse((await sql.query(
          'SELECT body FROM v2.approvals WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)', [...f.keys, f.plan.path.planId])).rows[0]?.body);
        const commandId = id + '-superseding-approval';
        const { actorId, principalId } = previous.owner;
        const approval = { ...previous, path, planRevision: plan.revision, planDigest: digest, approvalId: commandId, commandId };
        const head = (await sql.query(`UPDATE v2.goal_heads SET plan_id=$3,admission_open=false,revision=revision+1,sequence=sequence+1
          WHERE (scope_id,goal_id)=($1,$2) RETURNING sequence`, [...f.keys, path.planId])).rows[0];
        const event = EventSchema.parse({ version: 1, path: f.path, kind: 'approval', eventId: commandId, commandId,
          correlationId: commandId, sequence: Number(head?.sequence), scopeEpoch: epoch, occurredAt: previous.decidedAt,
          reference: { evidenceId: commandId, revision: plan.revision, digest: canonicalDigest(approval) } });
        await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
          [...f.keys, commandId, actorId, principalId, canonicalDigest(approval), event]);
        await sql.query('INSERT INTO v2.outbox (scope_id,goal_id,sequence,command_id,event_id,body) VALUES ($1,$2,$3,$4,$4,$5)',
          [...f.keys, event.sequence, commandId, event]);
        await sql.query(`INSERT INTO v2.approvals
          (scope_id,goal_id,plan_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
          VALUES ($1,$2,$3,$4,$4,$4,$5,$6,$7)`, [...f.keys, path.planId, commandId, digest, event.sequence, approval]);
      }));
    };

    const replaceArtifact = async (kind: 'digest' | 'bytes') => {
      const bytes = Buffer.from('Different bytes with the same evidenceId and revision');
      if (kind === 'bytes') {
        // Simulate a decryptor returning corrupt bytes after a successful open.
        replacementBytes = bytes;
        return;
      }
      const ref = { ...f.input.ref, digest: sha256(bytes) };
      const ciphertext = await f.encryption.seal(f.artifact.keyId, bytes, { scope: f.scope, brainId: f.input.brain, reference: ref });
      await withConnection(db, async sql => {
        assert.equal((await sql.query(`UPDATE v2.artifacts SET digest=$5,ciphertext=$6
          WHERE (scope_id,brain_id,evidence_id,revision)=($1,$2,$3,$4)`, [...bindingKey(f.input).slice(2), ref.digest, ciphertext])).rowCount, 1);
      });
    };

    return { ...f, read, resume, publish, legacy, count, remove, expectRead, expectDenied, bumpAcl, extra, supersede, replaceArtifact,
      atOrigin: (action: () => Promise<void>) => { beforeBackfill = action; } };
  }

  await t.test('F-02 checkpoint entry rev 2 wins over approved plan rev 1', async it => {
    const f = await fixture(it, 'checkpoint-acl');
    assert.deepEqual(await f.read(), f.plan.planning.provenance);
    await f.bumpAcl(f.input, true);
    const { ref, record, manifest } = await f.publish();
    assert.notDeepEqual(manifest, f.plan.planning.provenance);
    await f.remove(f.input);
    await f.expectRead(() => f.resume(ref), record, f.input);
  });

  await t.test('F-02 a plan-only rev 1 proof cannot adopt a readable ACL rev 2', async it => {
    const f = await fixture(it, 'plan-acl');
    await f.bumpAcl(f.input, true);
    assert.notDeepEqual(await f.read(), f.plan.planning.provenance);
    await f.remove(f.input);
    await f.expectDenied(f.read, /missing_evidence/, f.input);
  });

  await t.test('F-02 ACL rev 2 without access denies a published checkpoint', async it => {
    const f = await fixture(it, 'acl-denied');
    const { ref, record } = await f.publish();
    assert.deepEqual(await f.resume(ref), record);
    await f.remove(f.input);
    await f.bumpAcl(f.input, false);
    await f.expectDenied(() => f.resume(ref), /(?:missing_evidence|evidence_denied)/, f.input);
  });

  for (const variant of ['valid', 'reordered', 'missing sibling', 'denied sibling', 'wrong digest'] as const) {
    await t.test(`F-02 legacy 0011 decisionDigest with ${variant} search`, async it => {
      const f = await fixture(it, 'legacy-' + variant.replaceAll(' ', '-'));
      const primary = await f.extra('primary');
      const first = f.input;
      const second = await f.extra('second');
      const { ref, record } = await f.publish({ input: primary, search: [first, second],
        ...(variant === 'wrong digest' && { digest: sha256('Wrong complete search digest') }) });
      await f.legacy(record);
      await f.remove(primary, first, second);
      if (variant === 'valid') {
        await f.expectRead(() => f.resume(ref), record, primary, first, second);
        return;
      }
      if (variant === 'denied sibling') await f.bumpAcl(second, false);
      const operation = variant === 'reordered' ? () => f.read([primary, second, first], ref)
        : variant === 'missing sibling' ? () => f.read([primary, first], ref) : () => f.resume(ref);
      await f.expectDenied(operation, /(?:source_changed|evidence_denied|missing_evidence)/, primary, first, second);
    });
  }

  for (const variant of ['valid', 'wrong digest', 'primary drift'] as const) {
    await t.test(`F-02 legacy 0011 overlapping primary and search with ${variant} proof`, async it => {
      const f = await fixture(it, 'overlap-' + variant.replaceAll(' ', '-'));
      const search = variant === 'wrong digest' ? [f.input] : [await f.extra('sibling'), f.input];
      const { record, ref } = await f.publish({ search, drift: variant === 'primary drift',
        ...(variant === 'wrong digest' && { digest: sha256('Wrong overlapping search digest') }) });
      await f.legacy(record);
      await f.remove(...search);
      if (variant === 'valid') {
        await f.expectRead(() => f.resume(ref), record, ...search);
        const writers = await withConnection(db, sql => sql.query(`SELECT DISTINCT xmin::text FROM v2.goal_evidence_bindings
          WHERE (scope_id,goal_id)=($1,$2)`, f.keys));
        assert.equal(writers.rowCount, 1, 'the recovered rows must share one inserting transaction');
      } else {
        await f.expectDenied(() => f.resume(ref), /source_changed/, ...search);
      }
    });
  }

  await t.test('F-02 only the current approved plan can recover without a checkpoint', async it => {
    const f = await fixture(it, 'superseded');
    const { ref, record } = await f.publish();
    await f.remove(f.input);
    await f.expectRead(f.read, f.plan.planning.provenance, f.input);
    await f.remove(f.input);
    await f.supersede();
    await f.expectDenied(f.read, /missing_evidence/, f.input);
    await f.expectRead(() => f.resume(ref), record, f.input);
  });

  await t.test('F-02 plan head changes after proof selection and before the binding lock', async it => {
    const f = await fixture(it, 'head-race');
    await f.remove(f.input);
    let changed = false;
    f.atOrigin(async () => {
      await f.supersede();
      changed = true;
    });
    await f.expectDenied(f.read, /(?:source_changed|missing_evidence)/, f.input);
    assert.equal(changed, true);
  });

  for (const variant of ['digest', 'bytes'] as const) {
    await t.test(`F-02 changed artifact ${variant} cannot recover the original ref`, async it => {
      const f = await fixture(it, 'artifact-' + variant);
      const { ref } = await f.publish();
      await f.remove(f.input);
      await f.replaceArtifact(variant);
      await f.expectDenied(() => f.resume(ref), /(?:evidence_denied|missing_evidence|artifact_digest_mismatch)/, f.input);
    });
  }

  await t.test('F-02 a checkpoint-only item can resume twice with a single binding', async it => {
    const f = await fixture(it, 'checkpoint-only');
    const item = await f.extra('checkpoint-only');
    const { ref, record } = await f.publish({ evidence: [item] });
    await f.remove(item);
    await f.expectDenied(() => f.read([item]), /missing_evidence/, item);
    await f.expectRead(() => f.resume(ref), record, item);
  });

  for (const variant of ['unpublished', 'wrong Goal', 'missing item', 'manifest drift'] as const) {
    await t.test(`F-02 ${variant} checkpoint cannot fall back to a matching plan`, async it => {
      const f = await fixture(it, 'boundary-' + variant.toLowerCase().replaceAll(' ', '-'));
      const checkpoint = variant === 'wrong Goal' ? await fixture(it, 'foreign-checkpoint') : f;
      let ref: EvidenceRef;
      if (variant === 'missing item') {
        ({ ref } = await f.publish({ input: await f.extra('other-input') }));
      } else {
        ({ ref } = await checkpoint.publish({ unpublished: variant === 'unpublished', drift: variant === 'manifest drift' }));
      }
      await f.remove(f.input);
      if (variant === 'unpublished' || variant === 'wrong Goal') {
        await f.expectDenied(() => f.resume(ref), /reasoning_checkpoint_unavailable/, f.input);
      }
      if (variant === 'manifest drift') {
        await f.expectDenied(() => f.resume(ref), /(?:missing_evidence|reasoning_evidence_changed)/, f.input);
      }
      await f.expectDenied(() => f.read([f.input], ref), /missing_evidence/, f.input);
    });
  }

  for (const backfilled of [false, true]) {
    await t.test(`F-02 revoked Company grant denies ${backfilled ? 'an existing binding' : 'a missing binding'}`, async it => {
      const f = await fixture(it, backfilled ? 'company-backed' : 'company-missing');
      const item = await f.extra('company', true);
      const { ref, record } = await f.publish({ evidence: [item] });
      assert.deepEqual(await f.resume(ref), record);
      await f.remove(item);
      if (backfilled) await f.expectRead(() => f.resume(ref), record, item);
      await provision(db, async sql => {
        assert.equal((await sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
          [scopeKey(item.scope), item.brain])).rowCount, 1);
      });
      await assert.rejects(() => f.resume(ref), /evidence_denied/);
      assert.equal(await f.count(item), backfilled ? 1 : 0);
    });
  }

  // #576 B1: the Brain reader assigned to a Goal collects that Goal's company evidence through the production collector
  // as itself. Migration 0038 shows the Goal binding only to a member owning goal_read (or command/dispatch) on the Goal's
  // scope, and can_artifact still decides the artifact. Same subject, same frozen binding across every condition.
  await t.test('F-02 assigned reader collects company evidence only with Goal-scope goal_read and artifact access', async it => {
    const f = await fixture(it, 'assigned-reader');
    const item = await f.extra('assigned', true);
    const subject = { principalId: 'f02-assigned-reader', actorId: 'f02-assigned-actor' };
    // The assigned reader as the deployment resolves it: a specialist on channel `worker`, through PrincipalBroker.
    const assigned = createTrustedAdapter(() => ({ ...session(subject, f.scope, 'specialist'), channel: 'worker' as const }))(null);
    const readerGrant = { ...grant(subject, { version: 1, capabilityId: item.brain + '-assigned', action: 'read', purpose: 'reason',
      exportAllowed: false, resource: { scope: item.scope, kind: 'brain', resourceId: item.brain } }, item.brain + '-assigned', f.scope),
    kind: 'direct' as const, grantor: companyOwner.principal.subject, expiresAt: future };
    const membership = [scopeKey(f.scope), subject.principalId, subject.actorId];
    const setPrivileges = (scopeId: string, privileges: string[]) => provision(db, async sql => {
      assert.equal((await sql.query('UPDATE v2.memberships SET privileges=$4 WHERE (scope_id,principal_id,actor_id)=($1,$2,$3)',
        [scopeId, subject.principalId, subject.actorId, privileges])).rowCount, 1);
    });
    await provision(db, async sql => {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,'specialist',$4,ARRAY['reason'],ARRAY['read'])`, [...membership, epoch]);
      await seedFixtureIdentity(sql, assigned);
      const key = [scopeKey(item.scope), item.brain];
      await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$4,$5,$6,1,true)', [...key, item.brain + '-source', ...membership]);
      await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,1,true)', [...key, item.brain + '-document', ...membership]);
      await storeGrant(sql, readerGrant, companyOwner);
    });
    const reader = await resolveFixtureIdentity(db, assigned, journal);
    const refs = new Map([[subject.principalId, { grantId: readerGrant.grantId, revision: readerGrant.revision, revokeEpoch: readerGrant.revokeEpoch }]]);
    const denials: string[] = [];
    const collector = goalArtifactCollector(broker, f.decrypt, {
      purposes: { read: 'reason', export: 'verify' }, receipt: receipt => { denials.push(receipt.code); },
      policy: { gate, grant: (context, request) => Promise.resolve(request.resource.resourceId === item.brain
        ? refs.get(context.principal.subject.principalId) : undefined) },
      recovery: { pool: db, origin: () => Promise.resolve(undefined) },
    });
    const collect = () => collector.use(reader, f.path, [item], 'citation', it.signal, provenanceManifest);

    // Brain `read` alone: the Goal's binding is invisible to the reader, so the collector has nothing to collect.
    await assert.rejects(collect, /missing_evidence/);
    // goal_read on another scope does not count: only the Goal's own scope decides.
    await provision(db, async sql => {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,'specialist',$4,ARRAY['reason'],ARRAY['read','goal_read'])`,
      [scopeKey(organization), subject.principalId, subject.actorId, epoch]);
    });
    await assert.rejects(collect, /missing_evidence/);
    // Goal-scope goal_read with live artifact access: the exact frozen binding is collected.
    await setPrivileges(scopeKey(f.scope), ['read', 'goal_read']);
    const [collected] = await collect();
    assert.deepEqual(collected?.ref, item.ref);
    assert.equal(await f.count(item), 1, 'the same binding, never re-registered');
    // Artifact access withdrawn (document ACL revision without the reader): denied even with goal_read.
    await provision(db, async sql => {
      await sql.query('UPDATE v2.documents SET acl_revision=acl_revision+1 WHERE (scope_id,brain_id,document_id)=($1,$2,$3)',
        [scopeKey(item.scope), item.brain, item.brain + '-document']);
    });
    await assert.rejects(collect, /(?:missing_evidence|evidence_denied)/);
    assert.deepEqual(denials.length, 3, 'one denial receipt per refused collection');
  });
}
