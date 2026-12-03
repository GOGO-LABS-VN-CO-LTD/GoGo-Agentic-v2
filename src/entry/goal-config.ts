import { createPublicKey, verify } from 'node:crypto';
import { lstat } from 'node:fs/promises';
import type { Client } from '@temporalio/client';
import { z } from 'zod';
import { canonicalize } from '../contracts/digests.ts';
import { deny, id } from '../contracts/scope.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { AuthenticatedIdentity } from '../persistence/principal-broker.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy } from '../persistence/postgres.ts';

export type GoalCliDeployment = {
  sessionPublicKey: string;
  pool: ConnectionPool;
  journal: DenialAuthority;
  deployment: DeploymentPolicy;
  grant: IngressPolicy['grant'];
  intake: GoalArtifactIntake;
  authority?: CommandAuthority;
  client: Client;
  close?: () => Promise<void>;
};

export type GoalCliHost = Omit<GoalCliDeployment, 'sessionPublicKey'> & {
  authenticate: () => Promise<AuthenticatedIdentity>;
};

const sessionProof = z.strictObject({
  claims: z.strictObject({
    channel: z.literal('cli'), environmentId: id, externalId: z.string().min(1).max(512),
    sessionId: id, expiresAt: z.iso.datetime(),
  }),
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u),
});

async function readProof(): Promise<unknown> {
  if (process.stdin.isTTY) return deny('cli_session_required');
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const bytes of process.stdin as AsyncIterable<Buffer>) {
      size += bytes.length;
      if (size > 4096) return deny('cli_session_required');
      chunks.push(bytes);
    }
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  } catch {
    return deny('cli_session_required');
  }
}

export async function loadGoalCliHost(report: (phase: 'startup' | 'close', error: unknown) => void): Promise<GoalCliHost> {
  const moduleUrl = new URL(import.meta.filename.endsWith('.ts') ? './goal-deployment.mts' : './goal-deployment.mjs', import.meta.url);
  let deployment: GoalCliDeployment | undefined;
  try {
    const file = await lstat(moduleUrl);
    if (!file.isFile() || (file.mode & 0o022) !== 0 || (file.uid !== 0 && file.uid !== process.getuid?.())) {
      return deny('goal_cli_host_unavailable');
    }
    const { default: load } = await import('./goal-deployment.mjs');
    deployment = await load();
    const { sessionPublicKey, ...bindings } = deployment;
    const publicKey = createPublicKey(sessionPublicKey);
    if (publicKey.asymmetricKeyType !== 'ed25519' || typeof bindings.pool?.connect !== 'function'
        || typeof bindings.journal?.head !== 'function' || typeof bindings.grant !== 'function'
        || !bindings.deployment || !bindings.client || typeof bindings.intake?.resolve !== 'function') {
      return deny('goal_cli_host_unavailable');
    }
    const environmentId = bindings.deployment.environmentId;
    return {
      ...bindings,
      async authenticate() {
        const proof = sessionProof.safeParse(await readProof());
        if (!proof.success) return deny('cli_session_required');
        const { claims, signature } = proof.data;
        if (claims.environmentId !== environmentId || Date.parse(claims.expiresAt) <= Date.now()
            || !verify(null, Buffer.from(canonicalize(1, claims)), publicKey, Buffer.from(signature, 'base64url'))) {
          return deny('cli_session_required');
        }
        return { channel: claims.channel, externalId: claims.externalId, sessionId: claims.sessionId };
      },
    };
  } catch (error) {
    report('startup', error);
    try { await deployment?.close?.(); } catch (closeError) { report('close', closeError); }
    return deny('goal_cli_host_unavailable');
  }
}
