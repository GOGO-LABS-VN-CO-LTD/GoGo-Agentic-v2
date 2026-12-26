import { once } from 'node:events';
import { connect } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../brain/broker-ipc-wire.ts';
import { EvidenceFailure } from './collection.ts';
import { snapshotReaderSocketPath, SnapshotReadReply, SnapshotReadRequest, snapshotReadOpcode, snapshotReplyCap,
  snapshotRequestCap } from './snapshot-ipc-wire.ts';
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
