import { once } from 'node:events';
import { connect } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../brain/broker-ipc-wire.ts';
import { EvidenceFailure } from './collection.ts';
import { snapshotActiveOpcode, SnapshotActiveReply, snapshotArtifactCap, SnapshotOpenReply, snapshotOpenOpcode, snapshotReaderSocketPath,
  SnapshotReadReply, SnapshotReadRequest, snapshotReadOpcode, snapshotReplyCap, snapshotRequestCap, SnapshotSealReply,
  snapshotSealOpcode } from './snapshot-ipc-wire.ts';
import { sha256 } from '../contracts/digests.ts';
import type { ArtifactDecryptor, ArtifactEncryption } from '../persistence/artifact-encryption.ts';
import type { SnapshotReader } from './telegram-snapshot.ts';

export type SnapshotReaderClientPin = CaPin & TlsCredentials & Readonly<{ readerUri: string; path?: string }>;

// The worker's one client of the GitHub snapshot reader (Owner 2026-12-26). One request, no retry; a lost or unreadable
// answer is an error and the attempt parks before any provider turn. The worker still verifies what came back
// (verifySnapshotRead) and writes the pin through the trusted writer; the reader never writes.
export function createSnapshotReaderClient(pin: SnapshotReaderClientPin | null): SnapshotReader {
  const options = pin && { ca: pinnedCa(pin), path: unixPath(pin.path ?? snapshotReaderSocketPath), cert: pin.cert, key: pin.key,
    rejectUnauthorized: true, minVersion: 'TLSv1.3' as const, maxVersion: 'TLSv1.3' as const,
    checkServerIdentity: () => undefined };
  const readerUri = pin?.readerUri;
  return async (target, signal) => {
    let socket: TLSSocket | undefined;
    try {
      signal.throwIfAborted();
      if (!options || !readerUri) throw new EvidenceFailure('evidence_denied');
      const json = JSON.stringify(SnapshotReadRequest.parse({ repository: target.repository, repositoryId: target.repositoryId,
        installationId: target.installationId, baseRef: target.baseRef, paths: [...target.paths] }));
      const size = 1 + Buffer.byteLength(json);
      if (size > snapshotRequestCap) throw new EvidenceFailure('evidence_denied');
      socket = connect(options);
      const call = socketCall(socket, signal);
      await once(socket, 'secureConnect', { signal: AbortSignal.any([call.signal, AbortSignal.timeout(5_000)]) });
      if (pinnedPeerUri(socket, 'server') !== readerUri) throw new EvidenceFailure('evidence_denied');
      const request = frame(size);
      const body = frameBody(request);
      body[0] = snapshotReadOpcode;
      body.write(json, 1, 'utf8');
      const response = readFrame(socket, call, 1, snapshotReplyCap);
      socket.write(request);
      const reply = await response;
      const status = statusCodes[reply[0]!];
      if (status !== 'ok') throw new EvidenceFailure(status === 'denied' ? 'evidence_denied' : 'github_unavailable');
      const read = SnapshotReadReply.parse(JSON.parse(reply.subarray(1).toString('utf8')));
      return { commit: read.commit, files: read.files.map(file => ({ path: file.path, bytes: new Uint8Array(Buffer.from(file.bytes, 'base64')) })) };
    } finally {
      socket?.destroy();
    }
  };
}

// TGP-P1b I6 (#574, tgp1b-snapshot-key-design.md §2): the snapshot keyring's two clients over the same pinned transport.
// One request per connection, no retry, bounded by `timeoutMs` (well inside the idle-in-transaction budget: the worker's
// open runs on its publish/collector transaction). Any status other than ok is a denial; the caller parks.
export type SnapshotArtifactClientPin = SnapshotReaderClientPin & Readonly<{ timeoutMs?: number }>;

function snapshotRequest(pin: SnapshotArtifactClientPin | null) {
  const options = pin && { ca: pinnedCa(pin), path: unixPath(pin.path ?? snapshotReaderSocketPath), cert: pin.cert, key: pin.key,
    rejectUnauthorized: true, minVersion: 'TLSv1.3' as const, maxVersion: 'TLSv1.3' as const,
    checkServerIdentity: () => undefined };
  const readerUri = pin?.readerUri;
  const timeoutMs = pin?.timeoutMs ?? 10_000;
  return async (opcode: number, body: unknown, signal?: AbortSignal): Promise<unknown> => {
    let socket: TLSSocket | undefined;
    try {
      if (!options || !readerUri) throw new EvidenceFailure('evidence_denied');
      const json = body === undefined ? '' : JSON.stringify(body);
      const size = 1 + Buffer.byteLength(json);
      if (size > snapshotArtifactCap) throw new EvidenceFailure('evidence_denied');
      const bounded = AbortSignal.any([AbortSignal.timeout(timeoutMs), ...(signal ? [signal] : [])]);
      socket = connect(options);
      const call = socketCall(socket, bounded);
      await once(socket, 'secureConnect', { signal: call.signal });
      if (pinnedPeerUri(socket, 'server') !== readerUri) throw new EvidenceFailure('evidence_denied');
      const request = frame(size);
      frameBody(request)[0] = opcode;
      frameBody(request).write(json, 1, 'utf8');
      const response = readFrame(socket, call, 1, snapshotArtifactCap);
      socket.write(request);
      const reply = await response;
      if (statusCodes[reply[0]!] !== 'ok') throw new EvidenceFailure('evidence_denied');
      return JSON.parse(reply.subarray(1).toString('utf8'));
    } finally {
      socket?.destroy();
    }
  };
}

// The reasoning worker's open: the stored ID, ciphertext and original binding; the plaintext must carry the bound digest.
export function createSnapshotOpenClient(pin: SnapshotArtifactClientPin | null): ArtifactDecryptor {
  const request = snapshotRequest(pin);
  return async (keyId, ciphertext, binding) => {
    const reply = SnapshotOpenReply.parse(await request(snapshotOpenOpcode, { keyId, binding, ciphertext: ciphertext.toString('base64') }));
    const bytes = new Uint8Array(Buffer.from(reply.plaintext, 'base64'));
    if (sha256(bytes) !== binding.reference.digest) throw new EvidenceFailure('evidence_denied');
    return bytes;
  };
}

// The trusted writer's seal: `active` once per write (the ID it pins), then `seal` per file under that ID. The reply must
// name the pinned ID.
export function createSnapshotSealClient(pin: SnapshotArtifactClientPin | null) {
  const request = snapshotRequest(pin);
  return {
    active: async () => SnapshotActiveReply.parse(await request(snapshotActiveOpcode, undefined)).keyId,
    seal: async (keyId: string, plaintext: Uint8Array, binding: Parameters<ArtifactDecryptor>[2]) => {
      const reply = SnapshotSealReply.parse(await request(snapshotSealOpcode, { keyId, binding,
        plaintext: Buffer.from(plaintext).toString('base64') }));
      if (reply.keyId !== keyId) throw new EvidenceFailure('evidence_denied');
      return Buffer.from(reply.ciphertext, 'base64');
    },
  } satisfies Pick<ArtifactEncryption, 'seal'> & { active: () => Promise<string> };
}
