import { execFileSync } from 'node:child_process';
import { randomUUID, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, open, realpath, rm, writeFile } from 'node:fs/promises';
import { isAbsolute, join, relative } from 'node:path';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { GrantRefSchema, GrantSchema } from '../contracts/expansion.ts';
import { githubToken } from '../contracts/github.ts';
import { digest, id, PlanPathSchema, samePlan, sameSubject, SubjectSchema, revision } from '../contracts/scope.ts';
import { sandboxGitHubReadback } from '../execution/adapter.ts';
import { readG5OwnerKey } from '../persistence/g5-owner-key.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import { scopeKey, transaction, withConnection } from '../persistence/postgres.ts';
import { PlanCritic } from '../planning/critique.ts';
import { PostgresCritiqueLedger } from '../planning/critique-ledger.ts';
import { relayPilotCritiqueNotices } from './g5-pilot-critique.ts';
import { g5PilotEnvironment } from './g5-attempt-contracts.ts';
import type { PilotCustodyHost, PilotDispatchHost, PilotDispatchPorts } from './g5-pilot-dispatch-config.ts';
import { configurePilotDispatch, permitted, pilotPlanningServices, pilotTarget, requirePilot } from './g5-pilot-dispatch-config.ts';

const slug = pilotTarget.owner + '/' + pilotTarget.repo;
const origin = 'https://github.com/' + slug;
export const g5ReadTokenBundle = z.strictObject({
  token: githubToken,
  receipt: z.strictObject({
    claims: z.strictObject({
      purpose: z.literal('g5-github-installation-token-v1'), appId: z.literal(5992876),
      installationId: z.literal(pilotTarget.installationId),
      repository: z.strictObject({ id: z.literal(pilotTarget.repositoryId), full_name: z.literal(slug) }),
      permissions: z.strictObject({
        contents: z.literal('read'), pull_requests: z.literal('read'), metadata: z.literal('read').optional(),
      }),
      tokenDigest: digest, mintedAt: z.iso.datetime(), expiresAt: z.iso.datetime(),
    }),
    signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u),
  }),
});

const custodyPlan = z.strictObject({
  environmentId: id, policyDigest: digest, path: PlanPathSchema, planDigest: digest,
  memberships: z.array(z.strictObject({
    name: z.enum(['owner', 'worker']), role: z.enum(['owner', 'service']), subject: SubjectSchema,
    epoch: revision, purposes: z.array(id), privileges: z.array(id),
  })),
  grants: z.record(z.string(), GrantSchema.refine(grant => grant.kind === 'direct')),
});

async function custodyGrants(host: PilotCustodyHost) {
  const file = process.env.G5_APPROVED_CUSTODY_PLAN;
  requirePilot(file && isAbsolute(file) && await realpath(file) === file && inside(host.tenantRoot, file)
    && !inside(host.worktreeRoot, file), 'grant_lookup');
  const { planDigest: checksum, ...proposal } = custodyPlan.parse(JSON.parse((await privateBytes(file)).toString('utf8')));
  requirePilot(checksum === process.env.G5_APPROVED_CUSTODY_DIGEST && checksum === canonicalDigest(proposal)
    && proposal.environmentId === host.environmentId && proposal.policyDigest === host.policyDigest
    && samePlan(proposal.path, host.plan), 'grant_lookup');
  return proposal.grants;
}

function grantLookup(grants: Awaited<ReturnType<typeof custodyGrants>>): IngressPolicy['grant'] {
  return (context, { operation, resource }) => {
    const reviewGrant = operation === 'evidence.read' ? grants.ownerEvidenceRead
      : operation === 'evidence.export' ? grants.ownerEvidenceExport : undefined;
    const grant = context.principal.role === 'owner' && reviewGrant ? reviewGrant
      : operation === 'effect.preplan_read' && resource.resourceId === 'reasoning-launcher-claude'
        ? grants.criticPreplanRead : grants[operation];
    // PostgreSQL PolicyGate resolves this reference again with live authority.
    return Promise.resolve(grant && sameSubject(grant.grantee, context.principal.subject) ? GrantRefSchema.parse({
      grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch,
    }) : undefined);
  };
}

async function privateBytes(path: string, requireSingleLink = true) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    requirePilot(stat.isFile() && stat.uid === process.getuid?.() && (!requireSingleLink || stat.nlink === 1)
      && [0o400, 0o600].includes(stat.mode & 0o7777) && stat.size <= 256 * 1024, 'dispatch_file_custody');
    return file.readFile();
  } finally { await file.close(); }
}

function inside(root: string, path: string) {
  const delta = relative(root, path);
  return delta === '' || (!isAbsolute(delta) && delta !== '..' && !delta.startsWith('../'));
}

async function acknowledgeNotice(inbox: string, name: string, contents: Buffer) {
  const temporary = join(inbox, '.' + randomUUID());
  const file = join(inbox, name + '.json');
  try {
    await writeFile(temporary, contents, { flag: 'wx', mode: 0o600, flush: true });
    try { await link(temporary, file); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
  } finally { await rm(temporary, { force: true }); }
  requirePilot((await privateBytes(file, false)).equals(contents), 'workflow_notice_conflict');
  const directory = await open(inbox, constants.O_RDONLY | constants.O_NOFOLLOW);
  try { await directory.sync(); } finally { await directory.close(); }
}

async function requireSandboxHost(host: PilotCustodyHost) {
  requirePilot(host.environmentId === g5PilotEnvironment, 'pilot_environment');
  await permitted('sandbox_repository', () => Promise.resolve().then(() => {
    const url = execFileSync('/usr/bin/git', ['-C', host.repository, 'config', '--local', '--get-all', 'remote.origin.url'],
      { encoding: 'utf8', timeout: 4_000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    requirePilot(url === origin || url === origin + '.git', 'sandbox_repository');
  }));
}

async function deliverNotice(host: PilotCustodyHost, path: Pick<PilotCustodyHost['plan'], 'scope' | 'goalId'>, eventId: string, contents: unknown) {
  const inbox = process.env.G5_OWNER_NOTICE_INBOX;
  requirePilot(inbox && isAbsolute(inbox) && await permitted('workflow_notice_inbox', () => realpath(inbox)) === inbox && inside(host.tenantRoot, inbox)
    && !inside(host.worktreeRoot, inbox) && !inside(inbox, host.worktreeRoot), 'workflow_notice_inbox');
  const stat = await permitted('workflow_notice_inbox', () => lstat(inbox));
  requirePilot(stat.isDirectory() && stat.uid === process.getuid?.() && (stat.mode & 0o7777) === 0o700,
    'workflow_notice_inbox');
  requirePilot(path.goalId === host.plan.goalId && scopeKey(path.scope) === scopeKey(host.plan.scope), 'workflow_notice_binding');
  await acknowledgeNotice(inbox, canonicalDigest(eventId), Buffer.from(JSON.stringify(contents) + '\n'));
}

async function dispatch(host: PilotDispatchHost): Promise<PilotDispatchPorts> {
  await requireSandboxHost(host);
  const grants = await permitted('grant_lookup', () => custodyGrants(host));
  const grant = grantLookup(grants);
  const planning = await pilotPlanningServices({ scope: host.scope, environmentId: host.environmentId, plan: host.plan,
    ...host.planning, grant,
    custody: { ...host, notify: event => deliverNotice(host, event.path, event.eventId, event) },
    plannerGrants: { 'effect.preplan_read': grants['effect.preplan_read'], 'evidence.read': grants['evidence.read'],
      'evidence.export': grants['evidence.export'], critic: grants.criticPreplanRead },
    async briefCurrent() {
      await requireSandboxHost(host);
      return host.planning.briefCurrent();
    },
    approvalCurrent: (sql, approval) => grants.approvalGrant
      ? host.planning.approvalCurrent(sql, approval, grants.approvalGrant)
      : Promise.resolve(false),
  });
  return {
    grant,
    intake: planning.intake,
    authority: {
      ...planning.authority,
      approvalGrant: path => Promise.resolve(samePlan(path, host.plan) ? grants.approvalGrant : undefined),
    },
    planCandidate: planning.planCandidate,
    validateCandidate: planning.validateCandidate,
    ...(planning.beforePublish && { beforePublish: planning.beforePublish }),
    async attestPlan(context, candidate, request) {
      const critique = planning.critique;
      requirePilot(critique?.collector && typeof critique.authority === 'function', 'plan_critique');
      const authority = await critique.authority(context, candidate, request);
      requirePilot(typeof critique.dispatch?.run === 'function', 'plan_critique');
      const { reader, writer } = await host.critiqueLedger();
      const ledger = new PostgresCritiqueLedger(reader, writer);
      const critic = new PlanCritic(ledger, critique.collector, critique.dispatch,
        () => Promise.reject(new Error('pilot_finding_closure_requires_new_run')));
      const result = await critic.review(context, candidate, authority, AbortSignal.any([request.signal, AbortSignal.timeout(120_000)]));
      requirePilot(result.kind === 'reviewed' && result.ready, 'plan_critique');
    },
    notifyWorkflow: event => deliverNotice(host, event.path, event.eventId, event),
    attempt: {
      sign: host.issuerSignature,
      async provision(isolation) {
        requirePilot(scopeKey(isolation.scope) === scopeKey(host.scope), 'execution_binding_scope');
        await withConnection(await host.provision(), connection => transaction(connection, async sql => {
          await sql.query('SET LOCAL ROLE v2_provision');
          await sql.query(`INSERT INTO v2.execution_bindings
            (scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
            VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
          [scopeKey(isolation.scope), isolation.queueId, isolation.credentialId, isolation.repositoryId,
            isolation.worktreeId, isolation.leaseId, isolation]);
        }));
      },
      readRemote: sandboxGitHubReadback({
        async forRepository(target) {
          return permitted('remote_readback_token', async () => {
            const path = process.env.G5_GITHUB_READ_TOKEN_FILE;
            requirePilot(path && isAbsolute(path) && inside(host.tenantRoot, path)
              && await realpath(path) === path && !inside(host.worktreeRoot, path)
              && canonicalDigest(target) === canonicalDigest(pilotTarget), 'remote_readback_token');
            const bundle = g5ReadTokenBundle.parse(JSON.parse((await privateBytes(path)).toString('utf8')));
            const { claims, signature } = bundle.receipt;
            const issued = Date.parse(claims.mintedAt);
            const expires = Date.parse(claims.expiresAt);
            const key = await withConnection(host.observer, sql => readG5OwnerKey(sql, host.environmentId));
            const now = Date.now();
            requirePilot(issued <= now && now < expires && expires - issued <= 3_600_000
              && sha256(bundle.token) === claims.tokenDigest
              && verify(null, Buffer.from(canonicalDigest(claims), 'ascii'), key, Buffer.from(signature, 'base64url')),
            'remote_readback_token');
            return bundle.token;
          });
        },
      }),
    },
  };
}

configurePilotDispatch({
  dispatch,
  relayNotices(host, broker, context) {
    requirePilot(host.environmentId === g5PilotEnvironment, 'pilot_environment');
    return relayPilotCritiqueNotices(broker, context, host.plan, event => deliverNotice(host, event.path, event.eventId, event));
  },
  async cancelGrant(host) {
    await requireSandboxHost(host);
    return grantLookup(await permitted('grant_lookup', () => custodyGrants(host)));
  },
});
