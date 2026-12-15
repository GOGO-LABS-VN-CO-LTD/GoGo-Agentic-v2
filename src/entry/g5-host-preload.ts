import './execution-sqlite.ts';
import { join } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { daemonIdSchema, imageIdSchema } from '../contracts/execution.ts';
import { RolePolicySchema } from '../contracts/policy.ts';
import { digest, id, sameSubject } from '../contracts/scope.ts';
import { BuilderUsageBindingSchema, g5GuestProbe } from '../execution/adapter.ts';
import { parseG5WorkerPublicKey, requireG5WorkerKeyPin } from '../persistence/g5-owner-key.ts';
import { FileDenialJournal } from '../persistence/journal.ts';
import { PrincipalBroker } from '../persistence/policy.ts';
import type { ExecutionHostDeployment } from './execution-config.ts';
import { postgresPool, withConnection } from '../persistence/postgres.ts';
import { requireG5AppLogin } from './g5-app-login.ts';
import { G5ManifestSchema, G5WorkerProofSchema, verifyG5WorkerSignature } from './g5-attempt-contracts.ts';
import { configureExecutionDeployment, g5HostHome, privatePath, readPrivateFile } from './execution-config.ts';

const policySchema = z.strictObject({ environmentId: id, rolePolicy: RolePolicySchema });
const configSchema = z.object({
  G5_MANIFEST_PATH: z.string().min(1), G5_POLICY_PATH: z.string().min(1),
  G5_PG_CONFIG_PATH: z.string().min(1), G5_JOURNAL_ROOT: z.string().min(1),
  G5_JOURNAL_WITNESS: z.string().min(1), G5_JOURNAL_KEY: z.string().min(1),
  G5_USAGE_BINDING_PATH: z.string().min(1),
  G5_STOP_AUTHORITY_KEY: z.string().min(1),
  G5_WORKER_PROOF: z.string().min(1), G5_WORKER_PUBLIC_KEY: z.string().min(1),
  G5_INVENTORY_ROOT: z.string().min(1), G5_ARTIFACT_ROOT: z.string().min(1), G5_SLOT_PATH: z.string().min(1),
  G5_CREDENTIAL_STATE: z.string().min(1), G5_LEDGER_PATH: z.string().min(1), G5_CREDENTIAL_REF: id, G5_CREDENTIAL_TENANT: digest,
  G5_DOCKER_BINARY: z.string().startsWith('/'), G5_COLIMA_BINARY: z.string().startsWith('/'),
  G5_EGRESS_PREFIX: z.string().regex(/^[a-z][a-z0-9-]{2,40}$/u),
  G5_DAEMON_ID: daemonIdSchema, G5_HOST_ID: id, G5_BOOT_ID: z.uuid(),
  G5_WORKLOAD_IMAGE: imageIdSchema, G5_EGRESS_IMAGE: imageIdSchema,
});
const pgSchema = z.strictObject({ url: z.url().refine(url => /^postgres(?:ql)?:\/\//u.test(url)) });

async function load(): Promise<void> {
  const config = configSchema.parse(process.env);
  const operatorHome = g5HostHome();
  const read = async (path: string): Promise<string> => (await readPrivateFile(path, operatorHome)).toString('utf8');
  const [manifest, policy, pg, proof, publicKey, journalKey, stopAuthorityKey, usageBinding] = await Promise.all([
    read(config.G5_MANIFEST_PATH).then(data => G5ManifestSchema.parse(JSON.parse(data))),
    read(config.G5_POLICY_PATH).then(data => policySchema.parse(JSON.parse(data))),
    read(config.G5_PG_CONFIG_PATH).then(data => pgSchema.parse(JSON.parse(data))),
    read(config.G5_WORKER_PROOF).then(data => G5WorkerProofSchema.parse(JSON.parse(data))),
    readPrivateFile(config.G5_WORKER_PUBLIC_KEY, operatorHome).then(parseG5WorkerPublicKey),
    readPrivateFile(config.G5_JOURNAL_KEY, operatorHome),
    readPrivateFile(config.G5_STOP_AUTHORITY_KEY, operatorHome),
    read(config.G5_USAGE_BINDING_PATH).then(data => BuilderUsageBindingSchema.parse(JSON.parse(data))),
  ]);
  if (stopAuthorityKey.length !== 32 || stopAuthorityKey.equals(journalKey)) return;
  const { claims } = proof;
  const authentic = () => claims.sessionId === manifest.request.sessionId
    && canonicalDigest(claims.subject) === canonicalDigest(manifest.subject)
    && claims.requestDigest === canonicalDigest(manifest.request)
    && verifyG5WorkerSignature(proof, publicKey);
  if (!authentic() || canonicalDigest(manifest.request.path.scope) !== config.G5_CREDENTIAL_TENANT
      || manifest.workspace.credentialRef !== config.G5_CREDENTIAL_REF
      || !/^g5-proof(?:-[a-z0-9-]+)?\.txt$/u.test(manifest.request.write?.file ?? '')
      || manifest.workspace.allowedPaths.length !== 1 || manifest.workspace.allowedPaths[0] !== manifest.request.write?.file) return;
  const journalRoot = await privatePath(config.G5_JOURNAL_ROOT, operatorHome);
  const witness = await privatePath(config.G5_JOURNAL_WITNESS, operatorHome);
  await privatePath(join(journalRoot, 'denials.jsonl'), operatorHome);
  const journal = new FileDenialJournal(journalRoot, witness, journalKey);
  const processProbe = g5GuestProbe(config.G5_COLIMA_BINARY, config.G5_DAEMON_ID, config.G5_BOOT_ID, operatorHome);
  const credentials = { externalId: claims.externalId, sessionId: claims.sessionId };
  const verify: ExecutionHostDeployment['verify'] = credential => {
    if (!authentic() || credential.externalId !== claims.externalId || credential.sessionId !== claims.sessionId) {
      return Promise.reject(new Error('g5_worker_proof_invalid'));
    }
    return Promise.resolve({ channel: claims.channel, ...credentials });
  };
  // Publish holds the mutation fence on one connection while committing its dispatch marker on the other.
  const pool = postgresPool(pg.url, 2, { allowExitOnIdle: true, connectionTimeoutMillis: 4_000 });
  try {
    await requireG5AppLogin(pool);
    await withConnection(pool, sql => requireG5WorkerKeyPin(sql, policy.environmentId, publicKey));
    const broker = new PrincipalBroker(pool, journal, policy, verify);
    const resolved = await broker.resolve(credentials, manifest.request.path.scope);
    if (resolved.principal.role !== 'service' || !sameSubject(resolved.principal.subject, manifest.subject)) {
      throw new Error('g5_worker_binding_invalid');
    }
    configureExecutionDeployment({
      ...manifest, policy, pool, journal, credentials, verify, stopAuthorityKey, usageBinding,
      inventoryRoot: config.G5_INVENTORY_ROOT, artifactRoot: config.G5_ARTIFACT_ROOT,
      slotPath: config.G5_SLOT_PATH, ledgerPath: config.G5_LEDGER_PATH, dockerBinary: config.G5_DOCKER_BINARY,
      runtime: { hostId: config.G5_HOST_ID, bootId: config.G5_BOOT_ID, daemonId: config.G5_DAEMON_ID,
        image: config.G5_WORKLOAD_IMAGE, processProbe, limits: { startMs: 20_000, graceMs: 2_000, verifyMs: 10_000,
          heartbeatMs: 1_000, runMs: manifest.timeoutMs } },
      launcher: { operatorHome, daemonId: config.G5_DAEMON_ID, image: config.G5_WORKLOAD_IMAGE,
        egressImage: config.G5_EGRESS_IMAGE, egressPrefix: config.G5_EGRESS_PREFIX, credentialState: config.G5_CREDENTIAL_STATE,
        g5Credential: { tenant: config.G5_CREDENTIAL_TENANT, credentialRef: config.G5_CREDENTIAL_REF, operatorHome } },
    });
  } catch {
    await pool.end();
  }
}

// Leave the default denial active when any trusted prerequisite is unavailable.
try { await load(); } catch { /* Configuration can contain credentials. */ }
