import { X509Certificate } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { request } from 'node:https';
import { isIP } from 'node:net';
import { isAbsolute } from 'node:path';
import { z } from 'zod';
import { digest, id } from '../contracts/scope.ts';
import { pinnedCa } from './broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from './broker-ipc-wire.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';

const loginPath = '/api/v1/auth/login';
const selfPath = '/api/v1/users/me';
const maxBytes = 32 * 1024;
const credentials = z.strictObject({ username: z.email(), password: z.string().min(1) });
const accessToken = z.object({ access_token: z.string().min(1).max(16_384) });
const openApi = z.object({ paths: z.object({ [selfPath]: z.object({ get: z.object({}) }) }) });

// The deployment supplies the served OpenAPI snapshot bound to the pinned image and origin.
// `client` is the broker's own certificate (#576 B1): an F-05 gate authorizes the two native-auth routes only for this
// pinned peer on the shared origin, so the key is the broker's, read-only for the broker UID, never the receiver's.
export type BrainNativeAuthPin = CaPin & Readonly<{
  providerInstance: string;
  endpointId: string;
  origin: string;
  serverIdentity: string;
  audience: string | null;
  imageDigest: string | null;
  servedOpenApi: unknown;
  credentialMounts: ReadonlyMap<string, string>;
  client?: TlsCredentials;
}>;

// The origin decides where to connect, the pinned identity what to verify (SAN) and announce (SNI). Either they name
// the same host, or the origin dials an IP literal and the identity is a DNS name carried in SNI (#576 B1 front).
function originMatchesIdentity(hostname: string, serverIdentity: string) {
  return hostname === serverIdentity || (isIP(hostname) !== 0 && isIP(serverIdentity) === 0);
}

async function readCredentials(path: string, signal: AbortSignal) {
  signal.throwIfAborted();
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  const bytes = Buffer.alloc(maxBytes + 1);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || (stat.mode & 0o077) !== 0) throw new BrainIssuanceFailure('denied');
    let size = 0;
    while (size < bytes.length) {
      signal.throwIfAborted();
      const { bytesRead } = await file.read(bytes, size, bytes.length - size);
      if (bytesRead === 0) break;
      size += bytesRead;
    }
    signal.throwIfAborted();
    if (size > maxBytes) throw new BrainIssuanceFailure('denied');
    return credentials.parse(JSON.parse(bytes.toString('utf8', 0, size)));
  } finally {
    bytes.fill(0);
    await file.close();
  }
}

export function createBrainNativeAuthEndpoint(pin: BrainNativeAuthPin) {
  const { providerInstance, endpointId, audience, imageDigest, serverIdentity } = pin;
  if (!audience || !imageDigest || !digest.safeParse(imageDigest).success || !serverIdentity
      || !openApi.safeParse(pin.servedOpenApi).success) return undefined;
  const origin = new URL(pin.origin);
  if (origin.protocol !== 'https:' || origin.origin !== pin.origin || !id.safeParse(providerInstance).success
      || !id.safeParse(endpointId).success || !originMatchesIdentity(origin.hostname.replace(/^\[|\]$/g, ''), serverIdentity)) {
    throw new BrainIssuanceFailure('denied');
  }
  const ca = pinnedCa(pin);
  const client = pin.client ? { cert: pin.client.cert, key: pin.client.key } : {};
  const sni = isIP(serverIdentity) ? {} : { servername: serverIdentity };
  const mounts = new Map(pin.credentialMounts);
  for (const [reference, path] of mounts) {
    if (!id.safeParse(reference).success || !isAbsolute(path)) throw new BrainIssuanceFailure('denied');
  }

  async function call(path: typeof loginPath | typeof selfPath, parent: AbortSignal, expiresAt: number,
    headers: Record<string, string | number>, body?: Buffer): Promise<unknown> {
    const remaining = Math.min(5_000, expiresAt - Date.now());
    if (remaining <= 0) throw new BrainIssuanceFailure('timeout');
    const deadline = performance.now() + remaining;
    const timeout = AbortSignal.timeout(remaining);
    const signal = AbortSignal.any([parent, timeout]);
    const bytes = Buffer.alloc(maxBytes);
    try {
      signal.throwIfAborted();
      return await new Promise<unknown>((resolve, reject) => {
        const req = request(new URL(path, origin), {
          method: path === loginPath ? 'POST' : 'GET', agent: false, ca, rejectUnauthorized: true, signal, headers,
          ...client, ...sni,
          checkServerIdentity: (_name, cert) => {
            const peer = new X509Certificate(cert.raw);
            const name = isIP(serverIdentity) ? peer.checkIP(serverIdentity)
              : peer.checkHost(serverIdentity, { subject: 'never', wildcards: false });
            return name ? undefined : new BrainIssuanceFailure('denied');
          },
        }, response => {
          if (response.statusCode !== 200) {
            reject(new BrainIssuanceFailure('denied'));
            response.destroy();
            return;
          }
          let size = 0;
          response.on('error', reject);
          response.on('data', (chunk: Buffer) => {
            try {
              if (size + chunk.length > maxBytes) {
                reject(new BrainIssuanceFailure('denied'));
                response.destroy();
                return;
              }
              chunk.copy(bytes, size);
              size += chunk.length;
            } finally {
              chunk.fill(0);
            }
          });
          response.once('end', () => {
            try {
              if (performance.now() >= deadline || Date.now() >= expiresAt) throw new BrainIssuanceFailure('timeout');
              signal.throwIfAborted();
              resolve(JSON.parse(bytes.toString('utf8', 0, size)) as unknown);
            } catch (error) {
              reject(error instanceof BrainIssuanceFailure ? error
                : new BrainIssuanceFailure(signal.aborted ? 'unavailable' : 'denied'));
            }
          });
        });
        req.once('error', reject);
        req.end(body);
      });
    } catch (error) {
      if (parent.aborted && !timeout.aborted) parent.throwIfAborted();
      throw filterIssuanceFailure(error, timeout);
    } finally {
      bytes.fill(0);
    }
  }

  return {
    providerInstance, endpointId, audience,
    async login(reference: string, signal: AbortSignal, expiresAt: number) {
      const path = mounts.get(reference);
      if (!path) throw new BrainIssuanceFailure('denied');
      const secret = await readCredentials(path, signal);
      const body = Buffer.from(new URLSearchParams(secret).toString());
      try {
        return accessToken.parse(await call(loginPath, signal, expiresAt, {
          'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': body.length,
        }, body)).access_token;
      } finally {
        body.fill(0);
      }
    },
    self(jwt: string, signal: AbortSignal, expiresAt: number) {
      return call(selfPath, signal, expiresAt, { Authorization: 'Bearer ' + jwt });
    },
  };
}
