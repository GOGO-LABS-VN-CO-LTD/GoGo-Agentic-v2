import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';
import { JournalHeadSchema, transaction, transactionIO, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { issuanceHead } from './issuance.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';

const projection = z.object({
  consume_id: z.uuid(), credential_ref: id, cognee_user_id: z.uuid(), provider_instance: id,
  endpoint_id: id, dataset_id: z.uuid(), deadline: z.date(),
});
const jwtHeader = z.object({ alg: z.literal('HS256') });
const jwtPayload = z.object({ sub: z.uuid(), aud: z.union([z.string(), z.array(z.string())]), exp: z.int().positive() });
const subject = z.object({ id: z.uuid(), is_superuser: z.literal(false), is_active: z.literal(true) });

function jwtClaims(jwt: string, audience: string, now: number) {
  if (jwt.length > 16_384 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jwt)) {
    throw new BrainIssuanceFailure('denied');
  }
  const [header, payload] = jwt.split('.');
  const decode = (part: string) => {
    const bytes = Buffer.from(part, 'base64url');
    try { return JSON.parse(bytes.toString('utf8')) as unknown; }
    catch { throw new BrainIssuanceFailure('denied'); }
    finally { bytes.fill(0); }
  };
  const claims = jwtPayload.safeParse(decode(payload!)).data;
  if (!claims || !jwtHeader.safeParse(decode(header!)).success) throw new BrainIssuanceFailure('denied');
  const expiresAt = claims.exp * 1_000;
  if (expiresAt > now + 60_000
      || !(claims.aud === audience || (Array.isArray(claims.aud) && claims.aud.length === 1 && claims.aud[0] === audience))) {
    throw new BrainIssuanceFailure('denied');
  }
  if (expiresAt <= now) throw new BrainIssuanceFailure('timeout');
  return { subject: claims.sub, expiresAt };
}

type NativeEndpoint = Readonly<{
  providerInstance: string; endpointId: string; audience: string;
  login(credentialRef: string, signal: AbortSignal, expiresAt: number): Promise<string>;
  self(jwt: string, signal: AbortSignal, expiresAt: number): Promise<unknown>;
}>;

export type BrainWorkerBinding = Readonly<{ workerLogin: string; workloadId: string }>;

export function createBrainCredentialBroker<Peer>(config: {
  pool: ConnectionPool; denials: DenialAuthority; inventoryDigest: string;
  authenticate(peer: Peer, signal: AbortSignal): Promise<BrainWorkerBinding | undefined>;
  endpoints: readonly NativeEndpoint[];
  now?: () => number;
}) {
  const inventory = digest.parse(config.inventoryDigest);
  const now = config.now ?? Date.now;
  const endpointPins = config.endpoints.map(endpoint => Object.freeze({ ...endpoint }));
  return async (peer: Peer, raw: Uint8Array, invocationDigest: string, signal: AbortSignal) => {
    let handle: Buffer | undefined;
    let deadlineSignal: AbortSignal | undefined;
    try {
      signal.throwIfAborted();
      if (raw.byteLength !== 32) throw new BrainIssuanceFailure('denied');
      const ticketDigest = sha256(raw);
      const invocation = digest.safeParse(invocationDigest).data;
      if (!invocation) throw new BrainIssuanceFailure('denied');
      const binding = await config.authenticate(peer, signal);
      const workload = id.safeParse(binding?.workloadId).data;
      if (!binding || !workload) throw new BrainIssuanceFailure('denied');
      const { workerLogin } = binding;
      const consumed = await withConnection(config.pool, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_brain_broker');
        const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
        const { rows } = await sql.query(`SELECT * FROM v2.consume_brain_read_ticket_v2($1,$2,$3,$4,
          jsonb_populate_record(NULL::v2.brain_read_head,$5))`, [ticketDigest, workload, workerLogin, invocation, head]);
        if (rows.length === 0) throw new BrainIssuanceFailure('denied');
        return z.tuple([projection]).parse(rows)[0];
      }), signal);
      signal.throwIfAborted();
      const matches = endpointPins.filter(pin => pin.providerInstance === consumed.provider_instance
        && pin.endpointId === consumed.endpoint_id && pin.audience.length > 0);
      const endpoint = matches[0];
      if (matches.length !== 1 || !endpoint) throw new BrainIssuanceFailure('denied');
      const expiresAt = consumed.deadline.getTime();
      const remaining = expiresAt - now();
      if (remaining <= 0) throw new BrainIssuanceFailure('timeout');
      deadlineSignal = AbortSignal.timeout(Math.min(remaining, 300_000));
      const call = AbortSignal.any([signal, deadlineSignal]);
      call.throwIfAborted();
      const jwt = await endpoint.login(consumed.credential_ref, call, expiresAt);
      const claims = jwtClaims(jwt, endpoint.audience, now());
      if (claims.subject !== consumed.cognee_user_id) throw new BrainIssuanceFailure('denied');
      const verifiedUntil = Math.min(claims.expiresAt, expiresAt);
      const jwtLifetime = verifiedUntil - now();
      if (jwtLifetime <= 0) throw new BrainIssuanceFailure('timeout');
      const jwtDeadline = AbortSignal.timeout(jwtLifetime);
      const issueSignal = AbortSignal.any([call, jwtDeadline]);
      deadlineSignal = AbortSignal.any([deadlineSignal, jwtDeadline]);
      const observed = subject.safeParse(await endpoint.self(jwt, issueSignal, verifiedUntil)).data;
      issueSignal.throwIfAborted();
      if (observed?.id !== claims.subject) throw new BrainIssuanceFailure('denied');
      handle = randomBytes(32);
      const fingerprint = sha256(jwt);
      const handleDigest = sha256(handle);
      await withConnection(config.pool, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_brain_broker');
        const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
        const { rows } = await sql.query(`SELECT v2.commit_brain_jwt_issue($1,$2,$3,$4,$5,
          jsonb_populate_record(NULL::v2.brain_read_head,$6)) AS issuance_id`,
        [consumed.consume_id, observed.id, fingerprint, new Date(claims.expiresAt), handleDigest, head]);
        if (rows[0]?.issuance_id === null) throw new BrainIssuanceFailure('denied');
        z.uuid().parse(rows[0]?.issuance_id);
        issueSignal.throwIfAborted();
      }), issueSignal);
      issueSignal.throwIfAborted();
      if (verifiedUntil <= now()) throw new BrainIssuanceFailure('timeout');
      const result = { jwt, handle };
      handle = undefined;
      return result;
    } catch (error) {
      throw filterIssuanceFailure(error, deadlineSignal);
    } finally {
      handle?.fill(0);
    }
  };
}
