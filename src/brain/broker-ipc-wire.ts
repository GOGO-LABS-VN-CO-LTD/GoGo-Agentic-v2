import { X509Certificate } from 'node:crypto';
import { isAbsolute } from 'node:path';
import type { TLSSocket } from 'node:tls';
import { BrainIssuanceFailure } from './issuance-outcome.ts';

export const requestBytes = 64; // broker.issue: raw ticket[32], invocation digest[32]
export const maxJwtBytes = 16_384;
export const statusCodes = ['ok', 'denied', 'timeout', 'unavailable'] as const;
const version = 1;
const headerBytes = 5;
const lifetimeMs = 300_000;

export type TlsCredentials = Readonly<{ cert: Buffer; key: Buffer }>;
export type CaPin = Readonly<{ ca: Buffer; caFingerprint: string }>;

export function pinnedCa(pin: CaPin): Buffer {
  // Only one explicitly pinned CA goes into the trust store, with no ambient roots.
  const ca = new X509Certificate(pin.ca);
  if (!ca.ca || ca.fingerprint256.replaceAll(':', '').toLowerCase() !== pin.caFingerprint) {
    throw new BrainIssuanceFailure('denied');
  }
  return Buffer.from(ca.toString());
}

export function unixPath(path: string): string {
  if (!isAbsolute(path) || path.includes('\0')) throw new BrainIssuanceFailure('denied');
  return path;
}

export function pinnedPeerUri(socket: Pick<TLSSocket, 'authorized' | 'getProtocol' | 'getPeerX509Certificate' | 'isSessionReused'>,
  purpose: 'client' | 'server'): string | undefined {
  const peer = socket.getPeerX509Certificate();
  const eku = purpose === 'client' ? '1.3.6.1.5.5.7.3.2' : '1.3.6.1.5.5.7.3.1';
  // Node JSON-quotes individual SAN values when separators or escapes would be ambiguous.
  const names = peer?.subjectAltName?.match(/(?:[^",]|"(?:[^"\\]|\\.)*")+/g) ?? [];
  const identities = names.map(name => name.trimStart()).filter(name => name.startsWith('URI:'));
  const uri = identities[0]?.slice(4);
  if (socket.authorized && !socket.isSessionReused() && socket.getProtocol() === 'TLSv1.3' && peer?.keyUsage?.includes(eku)
      && identities.length === 1 && uri && /^[a-zA-Z][a-zA-Z0-9+.-]*:[a-zA-Z0-9:/@._%+~-]+$/.test(uri)) return uri;
}

export function socketCall(socket: TLSSocket, parent?: AbortSignal) {
  const disconnected = new AbortController();
  const stop = () => disconnected.abort();
  socket.once('close', stop);
  socket.once('end', stop);
  socket.on('error', stop);
  const deadline = AbortSignal.timeout(lifetimeMs);
  const signal = AbortSignal.any(parent ? [disconnected.signal, deadline, parent] : [disconnected.signal, deadline]);
  signal.addEventListener('abort', () => socket.destroy(), { once: true });
  if (signal.aborted) socket.destroy();
  return { signal, stop };
}

export function frame(size: number): Buffer {
  const output = Buffer.alloc(headerBytes + size);
  output[0] = version;
  output.writeUInt32BE(size, 1);
  return output;
}

export function frameBody(value: Buffer): Buffer {
  return value.subarray(headerBytes);
}

export function readFrame(socket: { on(event: 'data', listener: (chunk: Buffer) => void): unknown },
  call: ReturnType<typeof socketCall>, min: number, max: number): Promise<Buffer<ArrayBuffer>> {
  const { signal, stop } = call;
  return new Promise((resolve, reject) => {
    const header = Buffer.alloc(headerBytes);
    let headerSize = 0;
    let body: Buffer<ArrayBuffer> | undefined;
    let bodySize = 0;
    let delivered = false;
    const fail = () => {
      if (!delivered) body?.fill(0);
      reject(new BrainIssuanceFailure('unavailable'));
    };
    signal.addEventListener('abort', fail, { once: true });
    socket.on('data', (chunk: Buffer) => {
      try {
        if (delivered) {
          stop();
          return;
        }
        const prefix = Math.min(headerBytes - headerSize, chunk.length);
        chunk.copy(header, headerSize, 0, prefix);
        headerSize += prefix;
        if (headerSize !== headerBytes) return;
        if (!body) {
          const size = header.readUInt32BE(1);
          if (header[0] !== version || size < min || size > max) {
            stop();
            return;
          }
          body = Buffer.alloc(size);
        }
        const nextSize = bodySize + chunk.length - prefix;
        if (nextSize > body.length) {
          stop();
          return;
        }
        chunk.copy(body, bodySize, prefix);
        bodySize = nextSize;
        if (bodySize === body.length) {
          delivered = true;
          signal.removeEventListener('abort', fail);
          resolve(body);
        }
      } finally {
        chunk.fill(0);
      }
    });
    if (signal.aborted) fail();
  });
}
