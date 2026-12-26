import { createHash, sign } from 'node:crypto';
import { once } from 'node:events';
import { chmod, lstat, readFile } from 'node:fs/promises';
import type { Socket } from 'node:net';
import { createServer } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../../../src/brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../../../src/brain/broker-ipc-wire.ts';
import { snapshotReaderSocketPath, SnapshotReadRequest, snapshotReadOpcode, snapshotRequestCap } from '../../../src/context/snapshot-ipc-wire.ts';
import type { SnapshotReadRequest as Target } from '../../../src/context/snapshot-ipc-wire.ts';
import { snapshotFileBytesLimit } from '../../../src/context/telegram-snapshot.ts';
import type { SnapshotRead } from '../../../src/context/telegram-snapshot.ts';

// TGP-P1b step 5 (#574, Owner 2026-12-26): the GitHub snapshot reader. A separate process under the UID that holds the
// GitHub App private key, answering the worker over mTLS on a Unix socket. It lives outside `src/` so the worker's
// import graph never reaches a listener, the key or a network transport. Per request: the target must equal the read
// scope this reader was commissioned for (repository, IDs, ref, exact paths); an installation token is minted for that
// one repository with `contents: read` only; the ref resolves to one commit; each path is read at exactly that commit
// as a regular file whose bytes match its Git blob ID. It never writes: the worker verifies and the trusted writer pins.
// Owner/infra items, not set up here: the reader UID and socket directory, its certificate and the worker's client
// certificate, the App (contents:read on the one repository) and its key file's custody, the commissioned read scope.
export type SnapshotReaderPin = CaPin & TlsCredentials & Readonly<{ workerUri: string; path?: string }>;
export type SnapshotReadScope = Readonly<Target>;
type Read = (target: Target, signal: AbortSignal) => Promise<SnapshotRead>;

const sameScope = (target: Target, scope: SnapshotReadScope) => target.repository === scope.repository
  && target.repositoryId === scope.repositoryId && target.installationId === scope.installationId && target.baseRef === scope.baseRef
  && target.paths.length === scope.paths.length && target.paths.every((path, index) => path === scope.paths[index]);

export async function listenSnapshotReader(pin: SnapshotReaderPin, scopeInput: SnapshotReadScope, read: Read) {
  const scope = SnapshotReadRequest.parse(scopeInput);
  const path = unixPath(pin.path ?? snapshotReaderSocketPath);
  let ready = false;
  const connections = new Set<Socket>();
  const server = createServer({
    ca: pinnedCa(pin), cert: pin.cert, key: pin.key, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', requestCert: true,
    rejectUnauthorized: true, handshakeTimeout: 5_000,
  }, socket => {
    if (!ready || pinnedPeerUri(socket, 'client') !== pin.workerUri) {
      socket.destroy();
      return;
    }
    void serve(socket).catch(() => socket.destroy());
  });
  server.maxConnections = 4;
  server.on('connection', (socket: Socket) => {
    connections.add(socket);
    socket.once('close', () => connections.delete(socket));
  });

  async function serve(socket: TLSSocket) {
    const call = socketCall(socket);
    const timer = setTimeout(call.stop, 5_000);
    timer.unref();
    const request = await readFrame(socket, call, 2, snapshotRequestCap).finally(() => clearTimeout(timer));
    let reply: Buffer;
    try {
      if (request[0] !== snapshotReadOpcode) throw new Error('denied');
      const target = SnapshotReadRequest.parse(JSON.parse(request.subarray(1).toString('utf8')));
      if (!sameScope(target, scope)) throw new Error('denied');
      const result = await read(target, AbortSignal.timeout(60_000));
      if (result.files.length !== target.paths.length || result.files.some((file, index) => file.path !== target.paths[index])) {
        throw new Error('unavailable');
      }
      const json = JSON.stringify({ commit: result.commit,
        files: result.files.map(file => ({ path: file.path, bytes: Buffer.from(file.bytes).toString('base64') })) });
      reply = frame(1 + Buffer.byteLength(json));
      frameBody(reply)[0] = statusCodes.indexOf('ok');
      frameBody(reply).write(json, 1, 'utf8');
    } catch (error) {
      reply = frame(1);
      frameBody(reply)[0] = statusCodes.indexOf(error instanceof SyntaxError || (error as Error).message === 'denied'
        || (error as Error).name === 'ZodError' ? 'denied' : 'unavailable');
    }
    if (socket.destroyed) return;
    socket.end(reply);
  }

  try {
    server.listen({ path });
    await once(server, 'listening');
    await chmod(path, 0o660);
    ready = true;
  } catch (error) {
    if (server.listening) server.close();
    throw error;
  }
  return {
    close: () => new Promise<void>((resolve, reject) => {
      ready = false;
      for (const socket of connections) socket.destroy();
      server.close(error => error ? reject(error) : resolve());
    }),
  };
}

const base64url = (value: Buffer | string) => Buffer.from(value).toString('base64url');
// RS256 App JWT, backdated 60 s for clock drift, valid 9 minutes (GitHub caps at 10).
export function githubAppJwt(appId: string, privateKeyPem: string, now: Date) {
  const issued = Math.floor(now.getTime() / 1000) - 60;
  const unsigned = `${base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))}.${base64url(JSON.stringify({ iat: issued, exp: issued + 540, iss: appId }))}`;
  return `${unsigned}.${base64url(sign('RSA-SHA256', Buffer.from(unsigned), privateKeyPem))}`;
}

export type GitHubFetch = (url: string, init: { method: 'GET' | 'POST'; headers: Record<string, string>; body?: string;
  signal: AbortSignal }) => Promise<{ status: number; json(): Promise<unknown> }>;

// The network reader. Token per read, scoped to the one repository ID with `contents: read`; every request names the
// repository by ID (renames and transfers cannot redirect it) and each file is read at the resolved commit, never at the
// branch, so a branch moving between the ref and file reads cannot mix commits.
export function githubSnapshotReader(input: Readonly<{ appId: string; privateKeyPem: string; api?: string; fetch: GitHubFetch;
  now?: () => Date }>): Read {
  const api = input.api ?? 'https://api.github.com';
  const now = input.now ?? (() => new Date());
  return async (target, signal) => {
    const call = async (url: string, token: string, method: 'GET' | 'POST' = 'GET', body?: unknown) => {
      const response = await input.fetch(url, { method, signal, headers: { accept: 'application/vnd.github+json',
        authorization: `Bearer ${token}`, 'x-github-api-version': '2022-11-28', ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      if (response.status < 200 || response.status > 299) throw new Error('unavailable');
      return response.json() as Promise<Record<string, unknown>>;
    };
    const minted = await call(`${api}/app/installations/${target.installationId}/access_tokens`,
      githubAppJwt(input.appId, input.privateKeyPem, now()), 'POST',
      { repository_ids: [Number(target.repositoryId)], permissions: { contents: 'read' } });
    const token = minted.token;
    const permissions = minted.permissions as Record<string, unknown> | undefined;
    if (typeof token !== 'string' || !permissions || Object.keys(permissions).join() !== 'contents' || permissions.contents !== 'read') {
      throw new Error('unavailable');
    }
    const repo = `${api}/repositories/${target.repositoryId}`;
    const ref = await call(`${repo}/git/ref/heads/${target.baseRef.split('/').map(encodeURIComponent).join('/')}`, token);
    const object = ref.object as Record<string, unknown> | undefined;
    const commit = object?.sha;
    if (ref.ref !== `refs/heads/${target.baseRef}` || object?.type !== 'commit' || typeof commit !== 'string' || !/^[0-9a-f]{40}$/u.test(commit)) {
      throw new Error('unavailable');
    }
    const files: { path: string; bytes: Uint8Array }[] = [];
    for (const path of target.paths) {
      const file = await call(`${repo}/contents/${path.split('/').map(encodeURIComponent).join('/')}?ref=${commit}`, token);
      if (file.type !== 'file' || file.path !== path || file.encoding !== 'base64' || typeof file.content !== 'string'
          || typeof file.sha !== 'string' || typeof file.size !== 'number' || file.size > snapshotFileBytesLimit) {
        throw new Error('unavailable');
      }
      const bytes = Buffer.from(file.content.replace(/\n/gu, ''), 'base64');
      const blob = createHash('sha1').update(`blob ${bytes.byteLength}\0`).update(bytes).digest('hex');
      if (bytes.byteLength !== file.size || blob !== file.sha) throw new Error('unavailable');
      files.push({ path, bytes: new Uint8Array(bytes) });
    }
    return { commit, files };
  };
}

// The App key file: a regular file (no symlink) of the reader UID, mode 0600 or 0400; anything else fails closed.
export async function readGitHubAppKey(path: string, uid = process.getuid?.()) {
  const info = await lstat(path);
  if (!info.isFile() || (uid !== undefined && info.uid !== uid) || (info.mode & 0o077) !== 0) throw new Error('snapshot_reader_key_custody');
  return await readFile(path, 'utf8');
}

// The production reader: the custody-checked App key, global fetch (this process only), the commissioned scope, the socket.
export async function startSnapshotReader(input: Readonly<{ pin: SnapshotReaderPin; scope: SnapshotReadScope; appId: string;
  keyPath: string; api?: string }>) {
  const privateKeyPem = await readGitHubAppKey(input.keyPath);
  const fetcher: GitHubFetch = async (url, init) => {
    const response = await fetch(url, init);
    return { status: response.status, json: () => response.json() as Promise<unknown> };
  };
  return await listenSnapshotReader(input.pin, input.scope,
    githubSnapshotReader({ appId: input.appId, privateKeyPem, fetch: fetcher, ...(input.api ? { api: input.api } : {}) }));
}
