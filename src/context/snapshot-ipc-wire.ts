import { z } from 'zod';
import { snapshotFileBytesLimit } from './telegram-snapshot.ts';

// TGP-P1b step 5 (#574, Owner 2026-12-26: dev/policy/decisions-log.md): the worker <-> GitHub snapshot reader wire. The
// reader is a separate process under the UID that holds the GitHub App key; the worker reaches it only over mTLS on a
// Unix socket (the broker-ipc-wire framing) and gets no network transport of its own. One request per connection:
// opcode 1 then the JSON read target; the reply is one status byte, then (status ok) the commit and each file's bytes.
export const snapshotReaderSocketPath = '/run/gogo-snapshot/reader/rpc.sock';
export const snapshotReadOpcode = 1;
export const snapshotMaxPaths = 32;
export const snapshotRequestCap = 1 + 64 * 1024;
// Base64 of every file at the byte limit, plus framing.
export const snapshotReplyCap = 1 + Math.ceil(snapshotMaxPaths * snapshotFileBytesLimit * 4 / 3) + 64 * 1024;

const snapshotPath = z.string().min(1).max(512).refine(path => !path.startsWith('/') && !path.endsWith('/')
  && path.split('/').every(part => part !== '' && part !== '.' && part !== '..'), 'snapshot_path_invalid');

// What the worker asks for: the signed read scope of its bound route (snapshotTarget). The reader admits it only when
// it equals the scope the reader itself was commissioned for.
export const SnapshotReadRequest = z.strictObject({
  repository: z.string().regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u),
  repositoryId: z.string().regex(/^[1-9][0-9]{0,19}$/u),
  installationId: z.string().regex(/^[1-9][0-9]{0,19}$/u),
  baseRef: z.string().regex(/^[A-Za-z0-9._/-]{1,200}$/u),
  paths: z.array(snapshotPath).min(1).max(snapshotMaxPaths),
}).refine(target => new Set(target.paths).size === target.paths.length, 'snapshot_path_duplicate');
export type SnapshotReadRequest = z.infer<typeof SnapshotReadRequest>;

export const SnapshotReadReply = z.strictObject({
  commit: z.string().regex(/^[0-9a-f]{40}$/u),
  files: z.array(z.strictObject({ path: snapshotPath, bytes: z.base64() })).min(1).max(snapshotMaxPaths),
});
export type SnapshotReadReply = z.infer<typeof SnapshotReadReply>;
