import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';
import { JournalHeadSchema, transaction, transactionIO, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { issuanceHead } from './issuance.ts';

const projection = z.object({
  consume_id: z.uuid(), credential_ref: id, cognee_user_id: z.uuid(), provider_instance: id,
  endpoint_id: id, dataset_id: z.uuid(), deadline: z.date(),
});
const jwtHeader = z.object({ alg: z.literal('HS256') });
const jwtPayload = z.object({ sub: z.uuid(), aud: z.union([z.string(), z.array(z.string())]), exp: z.int().positive() });
const subject = z.object({ id: z.uuid(), is_superuser: z.literal(false), is_active: z.literal(true) });

function jwtClaims(jwt: string, audience: string, now: number) {
  if (jwt.length > 16_384 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jwt)) {
    throw new Error('brain_jwt_invalid');
  }
  const [header, payload] = jwt.split('.');
  jwtHeader.parse(JSON.parse(Buffer.from(header!, 'base64url').toString('utf8')));
  const claims = jwtPayload.parse(JSON.parse(Buffer.from(payload!, 'base64url').toString('utf8')));
  const expiresAt = claims.exp * 1_000;
  if (expiresAt <= now || expiresAt > now + 60_000
      || !(claims.aud === audience || (Array.isArray(claims.aud) && claims.aud.length === 1 && claims.aud[0] === audience))) {
    throw new Error('brain_jwt_invalid');
  }
  return { subject: claims.sub, expiresAt };
}

type NativeEndpoint = Readonly<{
  providerInstance: string; endpointId: string; audience: string;
  login(credentialRef: string, signal: AbortSignal): Promise<string>;
  self(jwt: string, signal: AbortSignal): Promise<unknown>;
}>;

export function createBrainCredentialBroker<Peer>(config: {
  pool: ConnectionPool; denials: DenialAuthority; inventoryDigest: string;
  authenticate(peer: Peer, signal: AbortSignal): Promise<string>;
  endpoints: readonly NativeEndpoint[];
  now?: () => number;
}) {
  const inventory = digest.parse(config.inventoryDigest);
  const now = config.now ?? Date.now;
  const endpointPins = config.endpoints.map(endpoint => Object.freeze({ ...endpoint }));
  return async (peer: Peer, raw: Uint8Array, invocationDigest: string, signal: AbortSignal) => {
    let handle: Buffer | undefined;
    try {
      signal.throwIfAborted();
      if (raw.byteLength !== 32) throw new Error('brain_ticket_invalid');
      const ticketDigest = sha256(raw);
      const invocation = digest.parse(invocationDigest);
      const workload = id.parse(await config.authenticate(peer, signal));
      const consumed = await withConnection(config.pool, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_brain_broker');
        const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
        const { rows } = await sql.query(`SELECT * FROM v2.consume_brain_read_ticket($1,$2,$3,
          jsonb_populate_record(NULL::v2.brain_read_head,$4))`, [ticketDigest, workload, invocation, head]);
        if (rows.length !== 1) throw new Error('brain_ticket_invalid');
        return projection.parse(rows[0]);
      }), signal);
      signal.throwIfAborted();
      const matches = endpointPins.filter(pin => pin.providerInstance === consumed.provider_instance
        && pin.endpointId === consumed.endpoint_id && pin.audience.length > 0);
      const endpoint = matches[0];
      if (matches.length !== 1 || !endpoint) throw new Error('brain_endpoint_unpinned');
      const remaining = consumed.deadline.getTime() - now();
      if (remaining <= 0) throw new Error('brain_ticket_expired');
      const call = AbortSignal.any([signal, AbortSignal.timeout(Math.min(remaining, 300_000))]);
      call.throwIfAborted();
      const jwt = await endpoint.login(consumed.credential_ref, call);
      const claims = jwtClaims(jwt, endpoint.audience, now());
      if (claims.subject !== consumed.cognee_user_id) throw new Error('brain_jwt_subject_invalid');
      const observed = subject.parse(await endpoint.self(jwt, call));
      if (observed.id !== claims.subject) throw new Error('brain_native_subject_invalid');
      call.throwIfAborted();
      handle = randomBytes(32);
      const fingerprint = sha256(jwt);
      const handleDigest = sha256(handle);
      await withConnection(config.pool, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_brain_broker');
        const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
        const { rows } = await sql.query(`SELECT v2.commit_brain_jwt_issue($1,$2,$3,$4,$5,
          jsonb_populate_record(NULL::v2.brain_read_head,$6)) AS issuance_id`,
        [consumed.consume_id, observed.id, fingerprint, new Date(claims.expiresAt), handleDigest, head]);
        if (!z.uuid().safeParse(rows[0]?.issuance_id).success) throw new Error('brain_issue_denied');
        call.throwIfAborted();
      }), call);
      call.throwIfAborted();
      if (claims.expiresAt <= now()) throw new Error('brain_jwt_expired');
      const result = { jwt, handle };
      handle = undefined;
      return result;
    } catch {
      throw new Error('brain_credential_unavailable');
    } finally {
      handle?.fill(0);
    }
  };
}
