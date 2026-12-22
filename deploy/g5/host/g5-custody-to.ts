import { constants, type Stats } from 'node:fs';
import { link, lstat, mkdtemp, open, readdir, realpath, rm, rmdir, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { createInterface } from 'node:readline/promises';
import {
  callerGrantRef, CallerGrantReissueReceiptSchema, callerGrantSuccessorId, isCurrentCallerGrantReissueReceipt,
  matchesCallerGrant, matchesPriorCallerReceipt, NewCallerGrantReissueReceiptSchema, type CallerGrant, type CallerGrantOperation,
} from '../../../src/contracts/caller-grant-reissue.ts';
import { canonicalDigest } from '../../../src/contracts/digests.ts';
import { rolePolicyDigest } from '../../../src/contracts/policy.ts';
import { digest, samePlan, sameSubject } from '../../../src/contracts/scope.ts';
import { g5PilotEnvironment } from '../../../src/entry/g5-attempt-contracts.ts';
import { PilotCustodyPlanSchema } from '../../../src/entry/g5-pilot-custody.ts';
import { pilotPlanPath } from '../../../tools/g5-pilot-dispatch.ts';
import { configSchema } from '../../../tools/g5-pilot.ts';

const maxFileSize = 256 * 1024;
const operations = ['goal.create', 'goal.control.owner', 'goal.read'] as const;

function requireCustody(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new Error(reason);
}

function inside(root: string, path: string) {
  const delta = relative(root, path);
  return delta !== '..' && !delta.startsWith('..' + sep) && !isAbsolute(delta);
}

async function privateJson(path: string, installed = false, staged?: Stats) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await handle.stat();
    const links = staged ? info.dev === staged.dev && info.ino === staged.ino && info.nlink <= 2 : info.nlink === 1;
    requireCustody(info.isFile() && info.uid === process.getuid?.() && links && info.size <= maxFileSize
      && (installed ? (info.mode & 0o7777) === 0o600 : [0o400, 0o600].includes(info.mode & 0o7777)), 'custody_file');
    return JSON.parse(await handle.readFile('utf8')) as unknown;
  } finally { await handle.close(); }
}

function isMissing(error: unknown) {
  return error instanceof Error && 'code' in error && error.code === 'ENOENT';
}

async function recoverPlanLink(path: string, checksum: string) {
  const published = await lstat(path);
  if (!published.isFile() || published.nlink !== 2) return;
  const parent = dirname(path);
  for (const entry of await readdir(parent, { withFileTypes: true })) {
    if (!entry.isDirectory() || !/^\.custody-to-[a-zA-Z0-9]{6}$/u.test(entry.name)) continue;
    const directory = join(parent, entry.name);
    const staging = await lstat(directory).catch((error: unknown) => { if (!isMissing(error)) throw error; });
    if (!staging || !staging.isDirectory() || staging.uid !== process.getuid?.() || (staging.mode & 0o7777) !== 0o700) continue;
    const temporary = join(directory, 'plan.json');
    const staged = await lstat(temporary).catch((error: unknown) => { if (!isMissing(error)) throw error; });
    if (!staged || staged.dev !== published.dev || staged.ino !== published.ino) continue;
    requireCustody(canonicalDigest(await privateJson(path, true, staged)) === checksum, 'custody_destination_conflict');
    await unlink(temporary).catch((error: unknown) => { if (!isMissing(error)) throw error; });
    await rmdir(directory).catch((error: unknown) => {
      // Leave any unrelated staging contents in place.
      if (!isMissing(error) && !(error instanceof Error && 'code' in error && error.code === 'ENOTEMPTY')) throw error;
    });
    return;
  }
}

async function installPlan(path: string, bytes: string, checksum: string) {
  const parent = dirname(path);
  const directory = await mkdtemp(join(parent, '.custody-to-'));
  try {
    const temporary = join(directory, 'plan.json');
    const file = await open(temporary, 'wx', 0o600);
    try {
      await file.writeFile(bytes);
      await file.sync();
    } finally { await file.close(); }
    try { await link(temporary, path); }
    catch (error) {
      if (!(error instanceof Error && 'code' in error && error.code === 'EEXIST')) throw error;
      await recoverPlanLink(path, checksum);
    }
  } finally { await rm(directory, { recursive: true, force: true }); }
  const directoryHandle = await open(parent, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { await directoryHandle.sync(); } finally { await directoryHandle.close(); }
}

function shellValue(value: string) {
  return "'" + value.replaceAll("'", "'\"'\"'") + "'";
}

async function main(args: string[]) {
  const [mode, configFile, fromPath, pinnedFrom, receiptFile, ...extra] = args;
  if (mode === 'review' && args.length === 2 && configFile) {
    const { planDigest, ...proposal } = PilotCustodyPlanSchema.parse(await privateJson(configFile));
    requireCustody(proposal.environmentId === g5PilotEnvironment && canonicalDigest(proposal) === planDigest, 'custody_review_digest');
    console.error(JSON.stringify({ ...proposal, planDigest }, null, 2));
    const input = createInterface({ input: process.stdin, output: process.stderr });
    try {
      requireCustody(await input.question('Enter the full reviewed planDigest: ') === planDigest, 'custody_owner_digest');
    } finally { input.close(); }
    console.log(planDigest);
    return;
  }
  const approvedTo = mode === 'install' ? extra[0] : undefined;
  const priorFile = mode === 'install' ? extra[1] : extra[0];
  requireCustody(configFile && fromPath && pinnedFrom && receiptFile
    && ((mode === 'propose' && extra.length <= 1)
      || (mode === 'install' && extra.length <= 2 && digest.safeParse(approvedTo).success))
    && digest.safeParse(pinnedFrom).success, 'custody_to_usage');
  const config = configSchema.parse(await privateJson(configFile));
  const settings = config.dispatch;
  requireCustody(settings && config.environmentId === g5PilotEnvironment
    && rolePolicyDigest(config.rolePolicy) === config.policyDigest, 'custody_to_config');
  const path = pilotPlanPath(config, settings.runId);
  requireCustody(isAbsolute(fromPath) && inside(settings.tenantRoot, fromPath) && !inside(settings.worktreeRoot, fromPath)
    && await realpath(fromPath) === fromPath, 'custody_from_path');
  const { planDigest: checksum, ...from } = PilotCustodyPlanSchema.parse(await privateJson(fromPath));
  requireCustody(checksum === pinnedFrom && canonicalDigest(from) === pinnedFrom && from.environmentId === config.environmentId
    && samePlan(from.path, path), 'custody_from_binding');

  const receipt = NewCallerGrantReissueReceiptSchema.parse(await privateJson(receiptFile));
  const { claims } = receipt;
  const sameDeployment = 'mode' in claims;
  const sourcePolicyMatches = from.policyDigest === config.policyDigest;
  requireCustody(canonicalDigest(claims) === receipt.proofDigest
    && claims.environmentId === config.environmentId && samePlan(claims.path, path) && claims.runId === settings.runId
    && sameSubject(claims.owner, config.identities.owner.subject) && claims.ownerEpoch === config.identities.owner.epoch
    && claims.policyDigest === config.policyDigest, 'custody_receipt_binding');
  if (sameDeployment) {
    requireCustody(sourcePolicyMatches && receipt.fromPolicyDigest === config.policyDigest
      && claims.sourceCustodyDigest === pinnedFrom, 'custody_receipt_binding');
  }
  if (claims.priorReceiptDigest) {
    requireCustody(priorFile && sourcePolicyMatches && (sameDeployment || receipt.fromPolicyDigest !== from.policyDigest),
      'custody_prior_receipt');
    const prior = CallerGrantReissueReceiptSchema.safeParse(await privateJson(priorFile)).data;
    const matchesInstalled = (operation: CallerGrantOperation, grant: CallerGrant) => {
      const installed = from.grants[operation];
      return installed && canonicalDigest(installed) === canonicalDigest(grant);
    };
    requireCustody(prior && matchesPriorCallerReceipt(prior, claims, receipt.fromPolicyDigest)
      && matchesInstalled('goal.control.owner', prior.grants['goal.control.owner'])
      && matchesInstalled('goal.read', prior.grants['goal.read'])
      && (!isCurrentCallerGrantReissueReceipt(prior) || matchesInstalled('goal.create', prior.grants['goal.create'])),
    'custody_prior_receipt');
  } else {
    requireCustody(!priorFile && (sameDeployment || (!sourcePolicyMatches && receipt.fromPolicyDigest === from.policyDigest)),
      'custody_receipt_binding');
  }
  const grants = { ...from.grants };
  for (const operation of operations) {
    const predecessor = from.grants[operation];
    const successor = receipt.grants[operation];
    requireCustody(predecessor?.kind === 'direct' && predecessor.policyVersion === config.rolePolicy.policyId
      && canonicalDigest(callerGrantRef(predecessor)) === canonicalDigest(claims.predecessors[operation])
      && matchesCallerGrant(predecessor, claims, operation) && matchesCallerGrant(successor, claims, operation)
      && successor.grantId !== predecessor.grantId && successor.grantId === callerGrantSuccessorId(receipt.proofDigest, operation)
      && successor.revision === 1 && successor.revokeEpoch === 0
      && successor.policyVersion === config.rolePolicy.policyId && successor.issuedAt === receipt.committedAt
      && successor.expiresAt === claims.expiresAt
      && (!sameDeployment || (Date.parse(predecessor.expiresAt) <= Date.parse(claims.issuedAt)
        && Date.parse(claims.issuedAt) <= Date.parse(receipt.committedAt)
        && Date.parse(receipt.committedAt) < Date.parse(claims.expiresAt)
        && canonicalDigest({ ...predecessor, ...callerGrantRef(successor), issuedAt: successor.issuedAt, expiresAt: successor.expiresAt })
          === canonicalDigest(successor)))
      && canonicalDigest(callerGrantRef(successor)) === canonicalDigest(receipt.successors[operation]), 'custody_receipt_grant');
    grants[operation] = successor;
  }
  const proposal = { ...from, policyDigest: claims.policyDigest, grants };
  const proposalDigest = canonicalDigest(proposal);
  const document = { ...proposal, planDigest: proposalDigest };
  if (mode === 'propose') {
    console.log(JSON.stringify(document, null, 2));
    return;
  }
  requireCustody(proposalDigest === approvedTo, 'custody_owner_digest');
  const destination = join(dirname(fromPath), 'plan-to-' + proposalDigest + '.json');
  requireCustody(destination !== fromPath && !inside(settings.worktreeRoot, destination), 'custody_destination');
  const bytes = JSON.stringify(document) + '\n';
  requireCustody(Buffer.byteLength(bytes) <= maxFileSize, 'custody_size');
  const checksumTo = canonicalDigest(document);
  await installPlan(destination, bytes, checksumTo);
  requireCustody(await realpath(destination) === destination && canonicalDigest(await privateJson(destination, true)) === checksumTo,
    'custody_destination_conflict');
  console.log('export G5_APPROVED_CUSTODY_PLAN=' + shellValue(destination));
  console.log('export G5_APPROVED_CUSTODY_DIGEST=' + shellValue(proposalDigest));
}

try { await main(process.argv.slice(2)); }
catch (error) {
  const reason = error instanceof Error && /^custody_[a-z_]+$/u.test(error.message) ? error.message : 'custody_to_failed';
  console.error('BLOCKED ' + reason);
  process.exitCode = 1;
}
