import { createHash, sign } from 'node:crypto';
import { once } from 'node:events';
import { constants } from 'node:fs';
import { chmod, open } from 'node:fs/promises';
import type { Socket } from 'node:net';
import { createServer } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../../../src/brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../../../src/brain/broker-ipc-wire.ts';
import { snapshotActiveOpcode, snapshotArtifactCap, SnapshotOpenRequest, snapshotOpenOpcode, snapshotReaderSocketPath, SnapshotReadRequest,
  snapshotReadOpcode, snapshotRequestCap, SnapshotSealRequest, snapshotSealOpcode } from '../../../src/context/snapshot-ipc-wire.ts';
import { sha256 } from '../../../src/contracts/digests.ts';
import { ArtifactEncryption } from '../../../src/persistence/artifact-encryption.ts';
import type { Keyring } from './g5-artifact-keyring.ts';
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
// `writerUri` (I6): the trusted snapshot writer's client identity, admitted only for the active-ID and seal operations.
export type SnapshotReaderPin = CaPin & TlsCredentials & Readonly<{ workerUri: string; writerUri?: string; path?: string }>;
// I6 (tgp1b-snapshot-key-design.md §2): the snapshot keyring this reader holds. Absent, the reader stays read-only.
// Seal is active-only (tgp1b-i6a-decisions.md ruling 2): the requested ID must equal the active ID at the seal, and the
// envelope is sealed under exactly that ID. A rotation during a snapshot attempt fails its later seals, so the attempt
// fails before its provisioning transaction and retries with a fresh pin. Open resolves any stored ID.
export type SnapshotArtifactKeys = Readonly<{ keyring: Keyring }>;
export type SnapshotReadScope = Readonly<Target>;
type Read = (target: Target, signal: AbortSignal) => Promise<SnapshotRead>;

const sameScope = (target: Target, scope: SnapshotReadScope) => target.repository === scope.repository
  && target.repositoryId === scope.repositoryId && target.installationId === scope.installationId && target.baseRef === scope.baseRef
  && target.paths.length === scope.paths.length && target.paths.every((path, index) => path === scope.paths[index]);

export async function listenSnapshotReader(pin: SnapshotReaderPin, scopeInput: SnapshotReadScope, read: Read, keys?: SnapshotArtifactKeys) {
  const scope = SnapshotReadRequest.parse(scopeInput);
  const path = unixPath(pin.path ?? snapshotReaderSocketPath);
  let ready = false;
  const connections = new Set<Socket>();
  const server = createServer({
    ca: pinnedCa(pin), cert: pin.cert, key: pin.key, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', requestCert: true,
    rejectUnauthorized: true, handshakeTimeout: 5_000,
  }, socket => {
    const peer = pinnedPeerUri(socket, 'client');
    const role = peer === pin.workerUri ? 'worker' : pin.writerUri !== undefined && peer === pin.writerUri ? 'writer' : undefined;
    if (!ready || !role) {
      socket.destroy();
      return;
    }
    void serve(socket, role).catch(() => socket.destroy());
  });
  server.maxConnections = 4;
  server.on('connection', (socket: Socket) => {
    connections.add(socket);
    socket.once('close', () => connections.delete(socket));
  });

  // I6: the snapshot keyring's envelope, keyed only by IDs the keyring resolves (an intake or unknown ID resolves to none).
  const encryption = keys && new ArtifactEncryption(keyId => keys.keyring.unwrap(keyId));
  const artifact = async (opcode: number, role: 'worker' | 'writer', body: Buffer): Promise<object> => {
    if (!keys || !encryption) throw new Error('denied');
    if (opcode === snapshotActiveOpcode) {
      if (role !== 'writer' || body.length !== 0) throw new Error('denied');
      return { keyId: await keys.keyring.activeId().catch(() => { throw new Error('denied'); }) };
    }
    const json: unknown = JSON.parse(body.toString('utf8'));
    if (opcode === snapshotSealOpcode) {
      if (role !== 'writer') throw new Error('denied');
      const request = SnapshotSealRequest.parse(json);
      const plaintext = Buffer.from(request.plaintext, 'base64');
      if (plaintext.byteLength > snapshotFileBytesLimit || sha256(plaintext) !== request.binding.reference.digest) throw new Error('denied');
      if (request.keyId !== await keys.keyring.activeId().catch(() => undefined)) throw new Error('denied');
      const sealed = await encryption.seal(request.keyId, plaintext, request.binding).catch(() => { throw new Error('denied'); });
      return { keyId: request.keyId, ciphertext: sealed.toString('base64') };
    }
    if (opcode === snapshotOpenOpcode) {
      if (role !== 'worker') throw new Error('denied');
      const request = SnapshotOpenRequest.parse(json);
      const opened = await encryption.open(request.keyId, Buffer.from(request.ciphertext, 'base64'), request.binding)
        .catch(() => { throw new Error('denied'); });
      if (opened.byteLength > snapshotFileBytesLimit || sha256(opened) !== request.binding.reference.digest) throw new Error('denied');
      return { plaintext: opened.toString('base64') };
    }
    throw new Error('denied');
  };

  async function serve(socket: TLSSocket, role: 'worker' | 'writer') {
    const call = socketCall(socket);
    const timer = setTimeout(call.stop, 5_000);
    timer.unref();
    // The frame bound is the largest operation's; each operation is bounded again once its opcode is known.
    const request = await readFrame(socket, call, 1, Math.max(snapshotRequestCap, snapshotArtifactCap)).finally(() => clearTimeout(timer));
    let reply: Buffer;
    try {
      if (request[0] !== snapshotReadOpcode) {
        const json = JSON.stringify(await artifact(request[0]!, role, request.subarray(1)));
        reply = frame(1 + Buffer.byteLength(json));
        frameBody(reply)[0] = statusCodes.indexOf('ok');
        frameBody(reply).write(json, 1, 'utf8');
        if (!socket.destroyed) socket.end(reply);
        return;
      }
      if (role !== 'worker' || request.length > snapshotRequestCap) throw new Error('denied');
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
// repository by ID (renames and transfers cannot redirect it) and every object is read from the resolved commit, never
// from the branch, so a branch moving between reads cannot mix commits. Each path is walked through the commit's own
// trees: every ancestor must be a directory entry (mode 040000) and the leaf a regular file (100644 or 100755), whose
// blob is then read by ID under the size cap, so an in-repository symlink, a submodule or a directory never yields bytes.
const sha1 = /^[0-9a-f]{40}$/u;
const regularModes = new Set(['100644', '100755']);
export function githubSnapshotReader(input: Readonly<{ appId: string; privateKeyPem: string; api?: string; fetch: GitHubFetch;
  now?: () => Date }>): Read {
  const api = input.api ?? 'https://api.github.com';
  const now = input.now ?? (() => new Date());
  return async (target, signal) => {
    const fail = (): never => { throw new Error('unavailable'); };
    // `return fail()` where narrowing must follow: a call alone does not narrow without an annotated declaration.
    const call = async (url: string, token: string, method: 'GET' | 'POST' = 'GET', body?: unknown) => {
      const response = await input.fetch(url, { method, signal, headers: { accept: 'application/vnd.github+json',
        authorization: `Bearer ${token}`, 'x-github-api-version': '2022-11-28', ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      if (response.status < 200 || response.status > 299) fail();
      const value = await response.json();
      return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : fail();
    };
    // The wire allows up to 20 digits; only an ID that survives the JSON number round trip unchanged is minted for.
    const repositoryId = Number(target.repositoryId);
    if (!Number.isSafeInteger(repositoryId) || String(repositoryId) !== target.repositoryId) fail();
    const minted = await call(`${api}/app/installations/${target.installationId}/access_tokens`,
      githubAppJwt(input.appId, input.privateKeyPem, now()), 'POST',
      { repository_ids: [repositoryId], permissions: { contents: 'read' } });
    const token = minted.token;
    const permissions = minted.permissions as Record<string, unknown> | undefined;
    const repositories = minted.repositories;
    if (typeof token !== 'string' || !permissions || Object.keys(permissions).join() !== 'contents' || permissions.contents !== 'read'
        || minted.repository_selection !== 'selected' || !Array.isArray(repositories) || repositories.length !== 1
        || (repositories[0] as Record<string, unknown> | null)?.id !== repositoryId) {
      return fail();
    }
    const repo = `${api}/repositories/${target.repositoryId}`;
    const ref = await call(`${repo}/git/ref/heads/${target.baseRef.split('/').map(encodeURIComponent).join('/')}`, token);
    const object = ref.object as Record<string, unknown> | undefined;
    const commit = object?.sha;
    if (ref.ref !== `refs/heads/${target.baseRef}` || object?.type !== 'commit' || typeof commit !== 'string' || !sha1.test(commit)) {
      return fail();
    }
    const pinned = await call(`${repo}/git/commits/${commit}`, token);
    const root = (pinned.tree as Record<string, unknown> | undefined)?.sha;
    if (pinned.sha !== commit || typeof root !== 'string' || !sha1.test(root)) return fail();
    const trees = new Map<string, Record<string, unknown>[]>();
    const entries = async (tree: string) => {
      const cached = trees.get(tree);
      if (cached) return cached;
      const listed = await call(`${repo}/git/trees/${tree}`, token);
      // A truncated listing cannot prove an entry's type; the tree must be read whole.
      if (listed.sha !== tree || listed.truncated !== false || !Array.isArray(listed.tree)) fail();
      const items = (listed.tree as unknown[]).map(item => item !== null && typeof item === 'object' ? item as Record<string, unknown> : fail());
      trees.set(tree, items);
      return items;
    };
    const files: { path: string; bytes: Uint8Array }[] = [];
    for (const path of target.paths) {
      const parts = path.split('/');
      let tree = root;
      let leaf: Record<string, unknown> | undefined;
      for (const [index, part] of parts.entries()) {
        const found = (await entries(tree)).filter(item => item.path === part);
        const entry = found.length === 1 ? found[0]! : fail();
        if (typeof entry.sha !== 'string' || !sha1.test(entry.sha)) fail();
        if (index < parts.length - 1) {
          if (entry.type !== 'tree' || entry.mode !== '040000') fail();
          tree = entry.sha as string;
        } else {
          if (entry.type !== 'blob' || typeof entry.mode !== 'string' || !regularModes.has(entry.mode)
              || typeof entry.size !== 'number' || entry.size > snapshotFileBytesLimit) {
            fail();
          }
          leaf = entry;
        }
      }
      const blobId = leaf?.sha as string;
      const blob = await call(`${repo}/git/blobs/${blobId}`, token);
      if (blob.sha !== blobId || blob.encoding !== 'base64' || typeof blob.content !== 'string' || typeof blob.size !== 'number'
          || blob.size > snapshotFileBytesLimit || blob.size !== leaf?.size) {
        fail();
      }
      const bytes = Buffer.from((blob.content as string).replace(/\n/gu, ''), 'base64');
      const id = createHash('sha1').update(`blob ${bytes.byteLength}\0`).update(bytes).digest('hex');
      if (bytes.byteLength !== blob.size || id !== blobId) fail();
      files.push({ path, bytes: new Uint8Array(bytes) });
    }
    return { commit, files };
  };
}

// The App key file: opened once without following a final symlink (and without blocking on a FIFO); that descriptor
// must be a regular file of the reader UID with mode exactly 0600 or 0400, and the key is read from the same descriptor,
// so a pathname swapped after the check cannot supply other bytes.
export async function readGitHubAppKey(path: string, uid = process.getuid?.()) {
  const custody = () => new Error('snapshot_reader_key_custody');
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch {
    throw custody();
  }
  try {
    const info = await handle.stat();
    const mode = info.mode & 0o7777;
    if (!info.isFile() || (uid !== undefined && info.uid !== uid) || (mode !== 0o600 && mode !== 0o400)) throw custody();
    return await handle.readFile('utf8');
  } finally {
    await handle.close();
  }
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
