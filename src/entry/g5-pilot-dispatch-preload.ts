import { execFileSync } from 'node:child_process';
import { createPublicKey, randomUUID, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, open, realpath, rm, writeFile } from 'node:fs/promises';
import { isAbsolute, join, relative } from 'node:path';
import { z } from 'zod';
import { canonicalDigest, planDigest, sha256 } from '../contracts/digests.ts';
import { PlanVersionSchema, ReplanDecisionSchema } from '../contracts/domain.ts';
import { ReplanCompletionSchema, ReplanEvidenceSchema } from '../contracts/replan.ts';
import { GrantRefSchema, GrantSchema } from '../contracts/expansion.ts';
import { githubToken } from '../contracts/github.ts';
import { digest, EvidenceRefSchema, id, PlanPathSchema, sameGoal, samePlan, sameSubject, SubjectSchema, revision } from '../contracts/scope.ts';
import { sandboxGitHubReadback } from '../execution/adapter.ts';
import { readG5OwnerKey } from '../persistence/g5-owner-key.ts';
import { CompletionReadback, requireReplanReconciliation } from '../persistence/replan.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { Sql } from '../persistence/postgres.ts';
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
  baseReviewer: z.strictObject({ subject: SubjectSchema, publicKey: z.string().max(512) }).optional(),
  replans: z.array(z.strictObject({
    decision: ReplanDecisionSchema,
    evidence: ReplanEvidenceSchema.array().min(1),
    candidate: PlanVersionSchema.optional(),
    completions: z.array(z.strictObject({ proof: ReplanCompletionSchema, receipt: EvidenceRefSchema, readback: CompletionReadback })).max(128).optional(),
    baseReviewSignature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u).optional(),
  })).max(8).optional(),
});

async function custodyGrants(host: PilotCustodyHost) {
  const file = process.env.G5_APPROVED_CUSTODY_PLAN;
  requirePilot(file && isAbsolute(file) && await realpath(file) === file && inside(host.tenantRoot, file)
    && !inside(host.worktreeRoot, file), 'grant_lookup');
  const { planDigest: checksum, ...proposal } = custodyPlan.parse(JSON.parse((await privateBytes(file)).toString('utf8')));
  requirePilot(checksum === process.env.G5_APPROVED_CUSTODY_DIGEST && checksum === canonicalDigest(proposal)
    && proposal.environmentId === host.environmentId && proposal.policyDigest === host.policyDigest
    && samePlan(proposal.path, host.plan), 'grant_lookup');
  return proposal;
}

function grantLookup(grants: z.infer<typeof custodyPlan>['grants']): IngressPolicy['grant'] {
  return (context, { operation, resource }) => {
    const reviewGrant = operation === 'evidence.read' ? grants.ownerEvidenceRead
      : operation === 'evidence.export' ? grants.ownerEvidenceExport : undefined;
    const planned = grants[operation + '/' + resource.resourceId];
    const grant = planned ?? (context.principal.role === 'owner' && reviewGrant ? reviewGrant
      : operation === 'effect.preplan_read' && resource.resourceId === 'reasoning-launcher-claude'
        ? grants.criticPreplanRead : grants[operation]);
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

export async function readPilotCompletion(sql: Sql, observation: {
  proof: z.infer<typeof ReplanCompletionSchema>;
  receipt: z.infer<typeof EvidenceRefSchema>;
  readback: z.infer<typeof CompletionReadback>;
}) {
  const { scope, goalId, planId, taskId, executionRunId } = observation.proof.path;
  const keys = [scopeKey(scope), goalId, planId, taskId, executionRunId];
  const { rows: [row] } = await sql.query(`SELECT exit_receipt FROM v2.executions
    WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)`, keys);
  const receipt = EvidenceRefSchema.safeParse(row?.exit_receipt).data;
  if (!receipt || canonicalDigest(observation.receipt) !== canonicalDigest(receipt)) return null;
  const { rows } = await sql.query(`SELECT body FROM v2.g5_verification_receipts
    WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5) AND signed_claims IS NOT NULL`, keys);
  const persisted = new Map(rows.map(({ body }) => [canonicalDigest(body), body]));
  const readback = CompletionReadback.safeParse({
    revision: observation.proof.exactRevision,
    checks: observation.readback.checks.map(check => persisted.get(canonicalDigest(check))),
  }).data;
  return readback && readback.revision === observation.readback.revision ? readback : null;
}

async function dispatch(host: PilotDispatchHost): Promise<PilotDispatchPorts> {
  await requireSandboxHost(host);
  const { grants, replans = [], baseReviewer } = await permitted('grant_lookup', () => custodyGrants(host));
  const grant = grantLookup(grants);
  const approvedCandidate = (path: z.infer<typeof PlanPathSchema>) => replans.find(item => item.candidate && samePlan(item.candidate.path, path));
  const approvalGrant = (path: z.infer<typeof PlanPathSchema>) => samePlan(path, host.plan) ? grants.approvalGrant
    : approvedCandidate(path) ? grants['approvalGrant/' + path.planId] : undefined;
  const planning = await pilotPlanningServices({ scope: host.scope, environmentId: host.environmentId, plan: host.plan,
    ...host.planning, grant,
    successorPlan: path => approvedCandidate(path)?.candidate,
    custody: { ...host, notify: event => deliverNotice(host, event.path, event.eventId, event) },
    plannerGrants: { 'effect.preplan_read': grants['effect.preplan_read'], 'evidence.read': grants['evidence.read'],
      'evidence.export': grants['evidence.export'], critic: grants.criticPreplanRead },
    async briefCurrent() {
      await requireSandboxHost(host);
      return host.planning.briefCurrent();
    },
    approvalCurrent(approval) {
      const saved = approvalGrant(approval.path);
      return saved ? host.planning.approvalCurrent(approval, saved) : Promise.resolve(false);
    },
  });
  return {
    grant,
    successorPlan: path => approvedCandidate(path)?.candidate,
    intake: planning.intake,
    authority: {
      ...planning.authority,
      approvalGrant: path => Promise.resolve(approvalGrant(path)),
      async reconcileAdmission(context, path, live) {
        if (!live.plan.planning.replan || !sameGoal(path, host.plan)) return false;
        const { broker } = host.planning.principal(context);
        return broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
          await requireReplanReconciliation(sql, path);
          return true;
        });
      },
      resolveReplan(context, decisionId, live) {
        const pin = replans.find(item => item.decision.decisionId === decisionId && samePlan(item.decision.path, live.plan.path));
        const target = live.plan.path;
        const permission = grants['replan.apply/' + target.planId] ?? grants['replan.apply'];
        requirePilot(pin && permission && sameGoal(target, host.plan) && sameSubject(permission.grantee, context.principal.subject),
          'pilot_replan_authority');
        return Promise.resolve({ version: 1, live, priorApproval: null, findings: [], trustedDecision: pin.decision,
          provenEquivalent: live.plan.tasks.map(task => task.path.taskId),
          grants: { version: 1, now: permission.issuedAt, policyVersion: permission.policyVersion, denyWatermark: 0,
            replayedDenyWatermark: 0, grants: [permission], revokedGrantIds: [] },
          authorization: { capability: permission.capability, grant: GrantRefSchema.parse({ grantId: permission.grantId,
            revision: permission.revision, revokeEpoch: permission.revokeEpoch }) } });
      },
      readReplanEvidence(_context, source, plan) {
        const matches = replans.flatMap(item => item.evidence.filter(evidence => samePlan(evidence.path, plan.path)
          && evidence.planDigest === planDigest(plan) && canonicalDigest(evidence.source) === canonicalDigest(source))
          .map(evidence => ({ item, evidence })));
        if (matches.length !== 1) return Promise.resolve(null);
        const { item, evidence } = matches[0]!;
        if (evidence.kind === 'base_movement') {
          const git = (...args: string[]) => execFileSync('/usr/bin/git', ['-C', host.repository, ...args], {
            encoding: 'utf8', timeout: 3_000, maxBuffer: 256 * 1024, stdio: ['ignore', 'pipe', 'ignore'],
          });
          if (![evidence.from, evidence.to].every(sha => /^[a-f0-9]{40}$/u.test(sha))
            || git('rev-parse', 'refs/heads/main').trim() !== evidence.to) return Promise.resolve(null);
          git('merge-base', '--is-ancestor', evidence.from, evidence.to);
          if (evidence.unrelated) {
            const reuse = evidence.reuseProof;
            const changed = git('diff', '--name-only', '-z', '--no-renames', evidence.from, evidence.to, '--').split('\0').filter(Boolean).sort();
            if (!reuse || reuse.revision !== evidence.to || !baseReviewer || !item.baseReviewSignature
              || sameSubject(baseReviewer.subject, plan.planning.author.subject) || sameSubject(baseReviewer.subject, host.planning.brief.owner)
              || source.digest !== canonicalDigest(reuse) || plan.planning.contracts.length
              || plan.tasks.some(task => changed.some(file => task.allowedPaths.some(path => file === path || file.startsWith(path + '/'))))) {
              return Promise.resolve(null);
            }
            git('diff', '--check', evidence.from, evidence.to, '--');
            const bindings = { repositoryId: evidence.repositoryId, from: evidence.from, to: evidence.to, changed };
            const checkReceipt = canonicalDigest({ ...bindings, check: 'git diff --check', result: 'pass' });
            const review = { ...bindings, checkReceipt, planDigest: evidence.planDigest, reviewer: baseReviewer.subject };
            const key = createPublicKey(baseReviewer.publicKey);
            if (key.asymmetricKeyType !== 'ed25519' || reuse.checkReceipt !== checkReceipt
              || reuse.independentReviewReceipt !== canonicalDigest({ review, signature: item.baseReviewSignature })
              || !verify(null, Buffer.from(canonicalDigest(review), 'ascii'), key, Buffer.from(item.baseReviewSignature, 'base64url'))) {
              return Promise.resolve(null);
            }
          }
        }
        return Promise.resolve(evidence);
      },
      readReplanCompletions(_context, _parent, candidate, eligible) {
        return Promise.resolve((approvedCandidate(candidate.path)?.completions ?? [])
          .map(item => item.proof).filter(proof => eligible.includes(proof.path.taskId)));
      },
      async readReplanCompletionProof(context, successor, proof) {
        const observation = approvedCandidate(successor.path)?.completions
          ?.find(item => canonicalDigest(item.proof) === canonicalDigest(proof));
        if (!observation) return null;
        const { broker } = host.planning.principal(context);
        return broker.run(context, { purpose: 'execution', action: 'read' }, sql => readPilotCompletion(sql, observation));
      },
      validateReplanEvidence(context, replacement) {
        const pinned = approvedCandidate(replacement.path)?.candidate;
        const { replan, ...planning } = replacement.planning;
        requirePilot(pinned && !pinned.planning.replan && replan && planDigest(pinned) === planDigest({ ...replacement, planning }),
          'pilot_successor_envelope');
        requirePilot(sameSubject(planning.author.subject, context.principal.subject), 'pilot_successor_author');
        return Promise.resolve();
      },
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
      const result = await critic.review(context, candidate, authority, request.signal);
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
  preplanNotice: (host, event) => deliverNotice(host, event.path, event.eventId, event),
  async cancelGrant(host) {
    await requireSandboxHost(host);
    return grantLookup((await permitted('grant_lookup', () => custodyGrants(host))).grants);
  },
});
