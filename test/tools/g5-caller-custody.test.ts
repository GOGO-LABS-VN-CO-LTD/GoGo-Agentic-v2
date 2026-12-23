import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomUUID, verify } from 'node:crypto';
import { link, mkdir, mkdtemp, readFile, realpath, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import {
  callerGrantOperations, callerGrantRef, callerGrantReissueBytes, CallerGrantReissueReceiptSchema,
  matchesPriorCallerReceipt, NewCallerGrantReissueClaimsSchema, SignedCallerGrantReissueSchema, type CallerGrant,
} from '../../src/contracts/caller-grant-reissue.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { OPERATION_REGISTRY, RolePolicySchema, rolePolicyDigest } from '../../src/contracts/policy.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { pilotDispatchBinding, pilotTarget } from '../../src/entry/g5-pilot-dispatch-config.ts';
import { g5PilotEnvironment } from '../../src/entry/g5-attempt-contracts.ts';
import { PilotCustodyPlanSchema } from '../../src/entry/g5-pilot-custody.ts';
import { pilotPlanPath } from '../../tools/g5-pilot-dispatch.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import '../../src/entry/g5-pilot-dispatch-preload.ts';

void test('#454 kit rollover produces TO custody that the production preload accepts', async t => {
  const tenantRoot = await realpath(await mkdtemp(join(tmpdir(), 'g5-caller-custody-')));
  t.after(() => rm(tenantRoot, { recursive: true, force: true }));
  const repository = join(tenantRoot, 'repository');
  const worktreeRoot = join(tenantRoot, 'worktrees');
  await mkdir(repository);
  await mkdir(worktreeRoot);
  execFileSync('git', ['init', '-q', repository]);
  execFileSync('git', ['-C', repository, 'config', 'remote.origin.url',
    `https://github.com/${pilotTarget.owner}/${pilotTarget.repo}`]);
  const scope = { version: 1, kind: 'organization', organizationId: 'pilot', workspaceId: 'work', productId: 'product' } as const;
  const runId = 'run-1';
  const path = pilotPlanPath({ scope }, runId);
  const fromPolicyDigest = 'a'.repeat(64);
  const rolePolicy = RolePolicySchema.parse({ version: 1, policyId: 'g5-macmini-pilot', operations: OPERATION_REGISTRY });
  const toPolicyDigest = rolePolicyDigest(rolePolicy);
  const owner = { actorId: 'g5-owner', principalId: 'g5-owner' };
  const issuedAt = new Date(Date.now() - 1000).toISOString();
  const expiresAt = new Date(Date.now() + 8 * 60_000).toISOString();
  const grant = (grantId: string, action: string, purpose: string): CallerGrant => ({
    version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0, policyVersion: rolePolicy.policyId,
    grantor: owner, grantee: owner, granteeScope: scope, issuedAt: '2026-01-01T00:00:00.000Z', expiresAt: '2026-01-01T00:15:00.000Z',
    delegationAllowed: false, capability: { version: 1, capabilityId: grantId, action, purpose, exportAllowed: false,
      resource: { kind: 'goal', scope, resourceId: path.goalId } },
  });
  const control = grant('old-control', 'control', 'execution');
  const read = grant('old-read', 'read', 'owner-review');
  const originalGrants = { 'goal.control.owner': control, 'goal.read': read, 'goal.create': grant('create', 'create', 'planning') };
  const from = { environmentId: g5PilotEnvironment, policyDigest: fromPolicyDigest, path, memberships: [], grants: originalGrants };
  const privateFile = async (path: string, data: string | Buffer) => {
    await writeFile(path, data, { mode: 0o600 });
    return path;
  };
  const fromPath = await privateFile(join(tenantRoot, 'plan.json'), JSON.stringify({ ...from, planDigest: canonicalDigest(from) }));
  const oldBytes = await readFile(fromPath);
  const approvalId = randomUUID();
  const legacyClaims = {
    version: 1, action: 'reissue-caller-grants', environmentId: g5PilotEnvironment, policyDigest: toPolicyDigest,
    transitionReceiptId: 'c'.repeat(64), owner, ownerEpoch: 1, path, runId, logicalRunId: 'logical-run',
    workflowLineage: 'a3a732a2-edbe-4cb5-82aa-e59eca3acc6d', expectedGeneration: 0, planDigest: 'd'.repeat(64),
    approvalId,
    predecessors: { 'goal.control.owner': callerGrantRef(control), 'goal.read': callerGrantRef(read) },
    nonce: 'nonce-1', issuedAt, expiresAt,
  } as const;
  const claims = { ...legacyClaims, nonce: 'current', predecessors: {
    ...legacyClaims.predecessors, 'goal.create': callerGrantRef(originalGrants['goal.create']),
  } };
  const keys = generateKeyPairSync('ed25519');
  const privateKey = await privateFile(join(tenantRoot, 'owner-key'), keys.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const publicKey = await privateFile(join(tenantRoot, 'owner-public'), keys.publicKey.export({ type: 'spki', format: 'pem' }));
  const draft = await privateFile(join(tenantRoot, 'draft.json'), JSON.stringify(claims));
  const signed = join(tenantRoot, 'signed.json');
  const signer = (fromFile: string, toFile: string) => execFileSync(process.execPath,
    ['--import', 'tsx', 'tools/g5-owner-sign.ts', 'reissue-caller-grants', privateKey, publicKey, fromFile, toFile], { encoding: 'utf8', stdio: 'pipe' });
  const extended = await privateFile(join(tenantRoot, 'extended.json'),
    JSON.stringify({ ...claims, expiresAt: new Date(Date.parse(issuedAt) + 15 * 60_000 + 1).toISOString() }));
  assert.throws(() => signer(extended, signed));
  const legacyDraft = await privateFile(join(tenantRoot, 'legacy-draft.json'), JSON.stringify(legacyClaims));
  assert.throws(() => signer(legacyDraft, signed));
  signer(draft, signed);
  const proof = SignedCallerGrantReissueSchema.parse(JSON.parse(await readFile(signed, 'utf8')));
  assert.equal(proof.claims.approvalId, approvalId);
  assert.deepEqual(proof.claims, claims);
  assert.equal(verify(null, callerGrantReissueBytes(claims), keys.publicKey, Buffer.from(proof.signature, 'base64url')), true);

  const successor = (old: CallerGrant, operation: keyof typeof callerGrantOperations, proofDigest: string) => ({
    ...old, grantId: 'g5-caller-' + canonicalDigest({ proofDigest, operation }), issuedAt, expiresAt,
  });
  const proofDigest = sha256(callerGrantReissueBytes(claims));
  const grants = {
    'goal.create': successor(originalGrants['goal.create'], 'goal.create', proofDigest),
    'goal.control.owner': successor(control, 'goal.control.owner', proofDigest),
    'goal.read': successor(read, 'goal.read', proofDigest),
  };
  const refs = (bodies: Record<string, CallerGrant>) =>
    Object.fromEntries(Object.entries(bodies).map(([operation, body]) => [operation, callerGrantRef(body)]));
  const receipt = { version: 1, proofDigest, claims, fromPolicyDigest, committedAt: issuedAt, grants, successors: refs(grants) };
  const legacyProofDigest = sha256(callerGrantReissueBytes(legacyClaims));
  const legacyGrants = {
    'goal.control.owner': successor(control, 'goal.control.owner', legacyProofDigest),
    'goal.read': successor(read, 'goal.read', legacyProofDigest),
  };
  const legacyReceipt = { ...receipt, claims: legacyClaims, proofDigest: legacyProofDigest, grants: legacyGrants,
    successors: { 'goal.control.owner': callerGrantRef(legacyGrants['goal.control.owner']), 'goal.read': callerGrantRef(legacyGrants['goal.read']) } };
  assert.deepEqual(CallerGrantReissueReceiptSchema.parse(legacyReceipt), legacyReceipt);
  assert.throws(() => CallerGrantReissueReceiptSchema.parse({ ...legacyReceipt, grants }));
  assert.throws(() => CallerGrantReissueReceiptSchema.parse({ ...receipt, successors: legacyReceipt.successors }));
  const receiptPath = await privateFile(join(tenantRoot, 'receipt.json'), JSON.stringify(receipt));
  const identity = { externalId: 'owner', subject: owner, epoch: 1, proofFile: 'owner-proof', publicKeyFile: publicKey };
  const config: PilotConfig = {
    environmentId: g5PilotEnvironment, rolePolicy, policyDigest: toPolicyDigest, scope,
    identities: { owner: identity, worker: { ...identity, externalId: 'worker', subject: { actorId: 'worker', principalId: 'worker' } } },
    database: { app: 'unused-app', doctor: 'unused-doctor' },
    custody: { directory: tenantRoot, witness: 'witness', keyFile: 'witness-key' },
    inventory: { artifact: 'inventory', signature: 'inventory-signature' },
    temporal: { serverDbHost: 'localhost', probeDbHost: 'localhost', serverDbPort: 55432, probeDbPort: 55432,
      frontendAddress: '127.0.0.1:7233', configFile: 'temporal-config', persistence: { version: '1.0' }, visibility: { version: '1.0' } },
    dispatch: { runId, createdAt: issuedAt, grantExpiresAt: expiresAt, namespace: 'pilot', agentId: 'pilot-agent',
      approvalCapabilityId: 'approval', repository, tenantRoot, worktreeRoot, credentialRef: 'credentials', baseSha: 'e'.repeat(40) },
  };
  const configPath = await privateFile(join(tenantRoot, 'pilot.json'), JSON.stringify(config));
  const original = { G5_APPROVED_CUSTODY_PLAN: process.env.G5_APPROVED_CUSTODY_PLAN,
    G5_APPROVED_CUSTODY_DIGEST: process.env.G5_APPROVED_CUSTODY_DIGEST };
  t.after(() => {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  process.env.G5_APPROVED_CUSTODY_PLAN = fromPath;
  process.env.G5_APPROVED_CUSTODY_DIGEST = canonicalDigest(from);
  const preload = pilotDispatchBinding();
  assert.ok(preload && 'cancelGrant' in preload);
  const host = { environmentId: g5PilotEnvironment, policyDigest: toPolicyDigest, plan: path, repository, tenantRoot, worktreeRoot };
  await preload.cancelGrant({ ...host, policyDigest: fromPolicyDigest });
  await assert.rejects(preload.cancelGrant(host), { message: 'grant_lookup' });

  const kit = (verb: string, oldPath = fromPath, pin = canonicalDigest(from), approval?: string) =>
    execFileSync('/bin/sh', ['deploy/g5/host/g5-custody-to.sh', verb, configPath, oldPath, pin, receiptPath,
      ...(approval ? [approval] : [])], { encoding: 'utf8', stdio: 'pipe' });
  const refusal = (reason: string) => (error: { stdout?: string; stderr?: string }) => {
    assert.equal(error.stdout, '');
    assert.match(error.stderr ?? '', new RegExp(reason, 'u'));
    return true;
  };
  const alias = join(tenantRoot, 'alias.json');
  await symlink(fromPath, alias);
  assert.throws(() => kit('propose', alias), refusal('custody_from_path'));
  assert.throws(() => kit('propose', fromPath, '0'.repeat(64)), refusal('custody_from_binding'));
  const otherPath = { ...from, path: { ...path, planId: 'different-plan' } };
  const wrongPlan = await privateFile(join(tenantRoot, 'wrong-plan.json'),
    JSON.stringify({ ...otherPath, planDigest: canonicalDigest(otherPath) }));
  assert.throws(() => kit('propose', wrongPlan, canonicalDigest(otherPath)), refusal('custody_from_binding'));
  await t.test('rejects a receipt whose grant and ref agree on the wrong successor ID', async () => {
    for (const operation of Object.keys(callerGrantOperations) as (keyof typeof callerGrantOperations)[]) {
      const forgedGrants = { ...grants, [operation]: { ...grants[operation], grantId: 'wrong-successor' } };
      const forgedReceipt = await privateFile(join(tenantRoot, 'forged-' + operation + '.json'),
        JSON.stringify({ ...receipt, grants: forgedGrants, successors: refs(forgedGrants) }));
      const forgedPlan = canonicalDigest({ ...from, policyDigest: toPolicyDigest, grants: forgedGrants });
      for (const verb of ['propose', 'install']) {
        assert.throws(() => execFileSync('/bin/sh', ['deploy/g5/host/g5-custody-to.sh', verb, configPath,
          fromPath, canonicalDigest(from), forgedReceipt, ...(verb === 'install' ? [forgedPlan] : [])], { encoding: 'utf8', stdio: 'pipe' }),
        refusal('custody_receipt_grant'));
      }
    }
  });
  const proposalFile = await privateFile(join(tenantRoot, 'proposal.json'), kit('propose'));
  const { planDigest, ...proposed } = PilotCustodyPlanSchema.parse(JSON.parse(await readFile(proposalFile, 'utf8')));
  assert.deepEqual(proposed, { ...from, policyDigest: toPolicyDigest, grants: { ...from.grants, ...grants } });
  assert.equal(planDigest, canonicalDigest(proposed));
  const review = (entered: string) => execFileSync('/bin/sh', ['deploy/g5/host/g5-custody-to.sh', 'review', proposalFile],
    { encoding: 'utf8', stdio: 'pipe', input: entered + '\n' });
  assert.throws(() => review(planDigest.slice(0, 12)), refusal('custody_owner_digest'));
  const approved = review(planDigest).trim();
  assert.throws(() => kit('install', fromPath, undefined, '0'.repeat(64)), refusal('custody_owner_digest'));
  const planPath = join(tenantRoot, 'plan-to-' + planDigest + '.json');
  await privateFile(planPath, '{}');
  assert.throws(() => kit('install', fromPath, undefined, planDigest), refusal('custody_destination_conflict'));
  assert.equal(await readFile(planPath, 'utf8'), '{}');
  await rm(planPath);
  const installed = kit('install', fromPath, undefined, approved);
  assert.equal(installed, `export G5_APPROVED_CUSTODY_PLAN='${planPath}'\nexport G5_APPROVED_CUSTODY_DIGEST='${planDigest}'\n`);
  assert.equal(kit('install', fromPath, undefined, planDigest), installed);
  assert.deepEqual(await readFile(fromPath), oldBytes);
  const installedStat = await stat(planPath);
  assert.deepEqual([installedStat.mode & 0o7777, installedStat.uid, installedStat.nlink], [0o600, process.getuid!(), 1]);
  assert.equal(await realpath(planPath), planPath);

  process.env.G5_APPROVED_CUSTODY_PLAN = planPath;
  process.env.G5_APPROVED_CUSTODY_DIGEST = planDigest;
  const lookup = await preload.cancelGrant(host);
  const context = { principal: { subject: owner, role: 'owner' } } as TenantContext;
  for (const operation of Object.keys(callerGrantOperations) as (keyof typeof callerGrantOperations)[]) {
    const { resource, purpose } = grants[operation].capability;
    const ref = await lookup(context, { version: 1, operation, resource, purpose, correlationId: 'custody-test' });
    assert.deepEqual(ref, receipt.successors[operation]);
  }
  assert.deepEqual(proposed.grants['goal.create'], grants['goal.create']);

  await t.test('F-02 Owner reviews through the kit entrypoint using the pinned checkout', async () => {
    const kitDir = join(tenantRoot, 'kit');
    await mkdir(kitDir);
    const release = join(tenantRoot, 'release');
    // Model the guest's supervisor-owned checkout with only the worktree trusted.
    const sourceGit = (...args: string[]) => execFileSync('git', args, {
      encoding: 'utf8', stdio: 'pipe', env: { ...process.env, GIT_TEST_ASSUME_DIFFERENT_OWNER: '1',
        GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_COUNT: '1',
        GIT_CONFIG_KEY_0: 'safe.directory', GIT_CONFIG_VALUE_0: process.cwd() },
    }).trim();
    const head = sourceGit('rev-parse', 'HEAD');
    // Share readable objects without asking upload-pack to reopen the supervisor's .git.
    execFileSync('git', ['init', '--quiet', release]);
    const objects = sourceGit('rev-parse', '--path-format=absolute', '--git-path', 'objects');
    await writeFile(join(release, '.git', 'objects', 'info', 'alternates'), objects + '\n');
    execFileSync('git', ['-C', release, 'checkout', '--quiet', '--detach', head]);
    await writeFile(join(release, '.git', 'info', 'exclude'), '/node_modules\n');
    await symlink(resolve('node_modules'), join(release, 'node_modules'));

    // Test the patch against the kit's dispatch entrypoint and its release/login guards.
    const kitSource = process.env.G5_TEST_UPGRADE_KIT;
    for (const name of ['g5-upgrade-00.sh', 'g5-early-common.sh']) {
      const source = kitSource ? join(kitSource, name) : `test/fixtures/g5-upgrade-kit/${name}.fixture`;
      await writeFile(join(kitDir, name), await readFile(source));
    }
    const commonPath = join(kitDir, 'g5-early-common.sh');
    await writeFile(commonPath, (await readFile(commonPath, 'utf8')).replace(/^sha=.*$/mu, 'sha=' + head));
    execFileSync('git', ['apply'], {
      cwd: kitDir, input: await readFile('deploy/g5/host/g5-upgrade-00-custody-to.patch'), stdio: 'pipe',
    });
    const entrypoint = (verb: string, input = planDigest) =>
      execFileSync('/bin/bash', [join(kitDir, 'g5-upgrade-00.sh'), 'custody-to', verb, basename(proposalFile)], {
        cwd: tenantRoot,
        env: { ...process.env, HOME: tenantRoot, OWNER_RELEASE: release,
          PATH: dirname(process.execPath) + ':' + process.env.PATH },
        encoding: 'utf8', stdio: 'pipe', input: input + '\n',
      });
    assert.equal(entrypoint('review').trim(), planDigest);
    assert.throws(() => entrypoint('review', planDigest.slice(0, 12)), refusal('custody_owner_digest'));
    await privateFile(join(release, 'untracked'), '');
    assert.throws(() => entrypoint('review'), refusal('Kiểm tra SHA và checkout sạch'));
    for (const verb of ['propose', 'install']) {
      assert.throws(() => entrypoint(verb), refusal('login shell của gogo-runtime'));
    }
  });

  await t.test('F-03 install retries after interruption between link and cleanup', async () => {
    const staging = await mkdtemp(join(tenantRoot, '.custody-to-'));
    const stagedPlan = join(staging, 'plan.json');
    // Reproduce the on-disk state immediately after link() has published the staged file.
    await link(planPath, stagedPlan);
    assert.equal((await stat(planPath)).nlink, 2);
    assert.equal(kit('install', fromPath, undefined, approved), installed);
    assert.equal((await stat(planPath)).nlink, 1);
    await assert.rejects(stat(stagedPlan), { code: 'ENOENT' });
    assert.equal(kit('install', fromPath, undefined, approved), installed);

    const foreignLink = join(tenantRoot, 'other-custody.json');
    await link(planPath, foreignLink);
    assert.throws(() => kit('install', fromPath, undefined, approved), refusal('custody_file'));
    assert.equal((await stat(foreignLink)).nlink, 2);
  });
  await t.test('legacy TO plan can roll forward with all three caller grants', async () => {
    const legacyPlan = { ...from, policyDigest: toPolicyDigest, grants: { ...from.grants, ...legacyGrants } };
    const legacyDigest = canonicalDigest(legacyPlan);
    const legacyPath = await privateFile(join(tenantRoot, 'plan-to-' + toPolicyDigest + '.json'),
      JSON.stringify({ ...legacyPlan, planDigest: legacyDigest }));
    const legacyBytes = await readFile(legacyPath);
    const priorFile = await privateFile(join(tenantRoot, 'prior-receipt.json'), JSON.stringify(legacyReceipt));
    const next = { ...claims, nonce: 'nonce-2', priorReceiptDigest: canonicalDigest(legacyReceipt),
      predecessors: { ...legacyReceipt.successors, 'goal.create': callerGrantRef(originalGrants['goal.create']) } };
    const nextDraft = await privateFile(join(tenantRoot, 'next-draft.json'), JSON.stringify(next));
    const nextSigned = join(tenantRoot, 'next-signed.json');
    signer(nextDraft, nextSigned);
    const nextProof = SignedCallerGrantReissueSchema.parse(JSON.parse(await readFile(nextSigned, 'utf8')));
    assert.deepEqual(nextProof.claims, next);
    assert.equal(verify(null, callerGrantReissueBytes(next), keys.publicKey, Buffer.from(nextProof.signature, 'base64url')), true);
    const nextProofDigest = canonicalDigest(next);
    const nextGrants = {
      'goal.create': successor(originalGrants['goal.create'], 'goal.create', nextProofDigest),
      'goal.control.owner': successor(legacyGrants['goal.control.owner'], 'goal.control.owner', nextProofDigest),
      'goal.read': successor(legacyGrants['goal.read'], 'goal.read', nextProofDigest),
    };
    const nextReceipt = await privateFile(join(tenantRoot, 'next-receipt.json'), JSON.stringify({
      ...receipt, claims: next, proofDigest: nextProofDigest, grants: nextGrants, successors: refs(nextGrants),
    }));
    const rollover = (verb: string, ...args: string[]) => execFileSync('/bin/sh', ['deploy/g5/host/g5-custody-to.sh', verb,
      configPath, legacyPath, legacyDigest, nextReceipt, ...args], { encoding: 'utf8', stdio: 'pipe' });
    assert.throws(() => rollover('propose'), refusal('custody_prior_receipt'));
    const otherReceipt = await privateFile(join(tenantRoot, 'different-receipt.json'),
      JSON.stringify({ ...legacyReceipt, claims: { ...legacyClaims, nonce: 'other' } }));
    assert.throws(() => rollover('propose', otherReceipt), refusal('custody_prior_receipt'));
    const output = rollover('propose', priorFile);
    const { planDigest: nextDigest, ...nextPlan } = PilotCustodyPlanSchema.parse(JSON.parse(output));
    assert.deepEqual(nextPlan, { ...legacyPlan, grants: nextGrants });
    const nextPath = join(tenantRoot, 'plan-to-' + nextDigest + '.json');
    assert.equal(rollover('install', nextDigest, priorFile),
      `export G5_APPROVED_CUSTODY_PLAN='${nextPath}'\nexport G5_APPROVED_CUSTODY_DIGEST='${nextDigest}'\n`);
    assert.deepEqual(await readFile(legacyPath), legacyBytes);
    process.env.G5_APPROVED_CUSTODY_PLAN = nextPath;
    process.env.G5_APPROVED_CUSTODY_DIGEST = nextDigest;
    const load = await preload.cancelGrant(host);
    for (const operation of Object.keys(callerGrantOperations) as (keyof typeof callerGrantOperations)[]) {
      const { resource, purpose } = nextGrants[operation].capability;
      assert.deepEqual(await load(context, { version: 1, operation, resource, purpose, correlationId: 'legacy-rollover' }),
        callerGrantRef(nextGrants[operation]));
    }
  });

  await t.test('#467 current TO custody rolls forward through the production shell', async () => {
    const nextIssuedAt = new Date().toISOString();
    const nextExpiresAt = new Date(Date.parse(nextIssuedAt) + 8 * 60_000).toISOString();
    const next = { ...claims, nonce: 'roll-forward', priorReceiptDigest: canonicalDigest(receipt),
      issuedAt: nextIssuedAt, expiresAt: nextExpiresAt,
      predecessors: receipt.successors };
    const prior = CallerGrantReissueReceiptSchema.parse(receipt);
    const currentClaims = NewCallerGrantReissueClaimsSchema.parse(next);
    assert.equal(matchesPriorCallerReceipt(prior, currentClaims, fromPolicyDigest), true);
    const mixedClaims = { ...currentClaims, predecessors: { ...currentClaims.predecessors,
      'goal.create': callerGrantRef({ ...grants['goal.create'], grantId: 'fixture-unspent-create' }),
    } };
    assert.equal(matchesPriorCallerReceipt(prior, mixedClaims, fromPolicyDigest), false,
      'current prior receipt must bind the create predecessor alongside control and read');
    const nextDraft = await privateFile(join(tenantRoot, 'chain-draft.json'), JSON.stringify(next));
    const nextSigned = join(tenantRoot, 'chain-signed.json');
    signer(nextDraft, nextSigned);
    const signedClaims = SignedCallerGrantReissueSchema.parse(JSON.parse(await readFile(nextSigned, 'utf8'))).claims;
    assert.deepEqual(signedClaims, next);
    const nextProofDigest = canonicalDigest(signedClaims);
    const nextGrants = {
      'goal.create': { ...successor(grants['goal.create'], 'goal.create', nextProofDigest), issuedAt: nextIssuedAt, expiresAt: nextExpiresAt },
      'goal.control.owner': { ...successor(grants['goal.control.owner'], 'goal.control.owner', nextProofDigest),
        issuedAt: nextIssuedAt, expiresAt: nextExpiresAt },
      'goal.read': { ...successor(grants['goal.read'], 'goal.read', nextProofDigest), issuedAt: nextIssuedAt, expiresAt: nextExpiresAt },
    };
    const nextReceipt = await privateFile(join(tenantRoot, 'chain-receipt.json'), JSON.stringify({
      ...receipt, claims: signedClaims, proofDigest: nextProofDigest, committedAt: nextIssuedAt, grants: nextGrants, successors: refs(nextGrants),
    }));
    const current = await privateFile(join(tenantRoot, 'current-custody.json'), await readFile(planPath));
    const currentBytes = await readFile(current);
    const rollover = (verb: string, pin: string, source: string, ...args: string[]) =>
      execFileSync('/bin/sh', ['deploy/g5/host/g5-custody-to.sh', verb, configPath, source, pin, nextReceipt, ...args],
        { encoding: 'utf8', stdio: 'pipe' });
    const output = rollover('propose', planDigest, current, receiptPath);
    const { planDigest: nextDigest, ...nextPlan } = PilotCustodyPlanSchema.parse(JSON.parse(output));
    assert.deepEqual(nextPlan, { ...proposed, grants: nextGrants });
    const nextPath = join(tenantRoot, 'plan-to-' + nextDigest + '.json');
    const reviewed = await privateFile(join(tenantRoot, 'chain-proposal.json'), output);
    const approval = execFileSync('/bin/sh', ['deploy/g5/host/g5-custody-to.sh', 'review', reviewed],
      { encoding: 'utf8', stdio: 'pipe', input: nextDigest + '\n' }).trim();
    assert.equal(approval, nextDigest);
    const mismatched = { ...proposed, grants: { ...grants,
      'goal.create': { ...grants['goal.create'], capability: { ...grants['goal.create'].capability, capabilityId: 'different-create' } },
    } };
    const mismatchPin = canonicalDigest(mismatched);
    const mismatchPath = await privateFile(join(tenantRoot, 'mismatched-custody.json'),
      JSON.stringify({ ...mismatched, planDigest: mismatchPin }));
    for (const verb of ['propose', 'install']) {
      const approvedDigest = verb === 'install' ? [approval] : [];
      assert.throws(() => rollover(verb, planDigest, current, ...approvedDigest), refusal('custody_prior_receipt'));
      assert.throws(() => rollover(verb, planDigest, current, ...approvedDigest, nextReceipt), refusal('custody_prior_receipt'));
      assert.throws(() => rollover(verb, mismatchPin, mismatchPath, ...approvedDigest, receiptPath), refusal('custody_prior_receipt'));
      await assert.rejects(stat(nextPath), { code: 'ENOENT' });
      assert.deepEqual(await readFile(current), currentBytes);
    }
    assert.equal(rollover('install', planDigest, current, approval, receiptPath),
      `export G5_APPROVED_CUSTODY_PLAN='${nextPath}'\nexport G5_APPROVED_CUSTODY_DIGEST='${approval}'\n`);
    assert.deepEqual(JSON.parse(await readFile(nextPath, 'utf8')), { ...nextPlan, planDigest: approval });
    assert.deepEqual(await readFile(current), currentBytes);
  });

  await t.test('#545 same-deployment custody TO requires the signed source pin and keeps the rest of the plan', async () => {
    const sameFrom = { ...from, policyDigest: toPolicyDigest,
      grants: { ...from.grants, 'goal.status': grant('status', 'read', 'planning') } };
    const sourceCustodyDigest = canonicalDigest(sameFrom);
    const source = await privateFile(join(tenantRoot, 'same-source.json'),
      JSON.stringify({ ...sameFrom, planDigest: sourceCustodyDigest }));
    const { transitionReceiptId, ...common } = claims;
    assert.ok(transitionReceiptId);
    const sameClaims = { ...common, mode: 'same-deployment', sourceCustodyDigest };
    const sameProofDigest = canonicalDigest(sameClaims);
    const sameGrants = {
      'goal.create': successor(originalGrants['goal.create'], 'goal.create', sameProofDigest),
      'goal.control.owner': successor(control, 'goal.control.owner', sameProofDigest),
      'goal.read': successor(read, 'goal.read', sameProofDigest),
    };
    const sameReceipt = { ...receipt, mode: 'same-deployment', claims: sameClaims, fromPolicyDigest: toPolicyDigest,
      proofDigest: sameProofDigest, grants: sameGrants, successors: refs(sameGrants) };
    const sameFile = await privateFile(join(tenantRoot, 'same-receipt.json'), JSON.stringify(sameReceipt));
    const runKit = (verb: string, ...args: string[]) => execFileSync('/bin/sh', ['deploy/g5/host/g5-custody-to.sh',
      verb, configPath, source, sourceCustodyDigest, sameFile, ...args], { encoding: 'utf8', stdio: 'pipe' });
    const output = runKit('propose');
    const { planDigest: approved, ...sameTo } = PilotCustodyPlanSchema.parse(JSON.parse(output));
    assert.deepEqual(sameTo, { ...sameFrom, grants: { ...sameFrom.grants, ...sameGrants } });
    const sameProposal = await privateFile(join(tenantRoot, 'same-proposal.json'), output);
    assert.equal(execFileSync('/bin/sh', ['deploy/g5/host/g5-custody-to.sh', 'review', sameProposal],
      { input: approved + '\n', encoding: 'utf8', stdio: 'pipe' }).trim(), approved);
    const sourceBytes = await readFile(source);
    const destination = join(tenantRoot, 'plan-to-' + approved + '.json');
    const otherClaims = { ...sameClaims, sourceCustodyDigest: 'f'.repeat(64) };
    await privateFile(sameFile, JSON.stringify({ ...sameReceipt, claims: otherClaims, proofDigest: canonicalDigest(otherClaims) }));
    assert.throws(() => runKit('install', approved), refusal('custody_receipt_binding'));
    await privateFile(sameFile, JSON.stringify(sameReceipt));
    assert.throws(() => runKit('install', 'e'.repeat(64)), refusal('custody_owner_digest'));
    await assert.rejects(stat(destination), { code: 'ENOENT' });
    runKit('install', approved);
    assert.deepEqual(JSON.parse(await readFile(destination, 'utf8')), { ...sameTo, planDigest: approved });
    assert.deepEqual(await readFile(source), sourceBytes);
  });
});
