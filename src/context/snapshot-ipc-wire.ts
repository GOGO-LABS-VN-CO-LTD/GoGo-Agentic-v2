import { z } from 'zod';
import { EvidenceRefSchema, id, ScopeSchema } from '../contracts/scope.ts';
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

// TGP-P1b I6 (#574, tgp1b-snapshot-key-design.md §2): the same reader process holds the snapshot keyring. The trusted
// writer's identity asks for the active snapshot key ID (opcode 4, no body) and seals each verified file under the ID it
// pinned for the whole write (opcode 2); the reasoning worker's identity opens a stored artifact by its stored ID,
// ciphertext and original binding (opcode 3). Each operation is admitted for one peer identity only.
export const snapshotSealOpcode = 2;
export const snapshotOpenOpcode = 3;
export const snapshotActiveOpcode = 4;
// One file at the byte limit, sealed (version, nonce, tag: 29 bytes) and base64-encoded, plus its binding.
export const snapshotArtifactCap = 1 + Math.ceil((snapshotFileBytesLimit + 29) * 4 / 3) + 16 * 1024;
const ArtifactBinding = z.strictObject({ scope: ScopeSchema, brainId: id, reference: EvidenceRefSchema });
export const SnapshotSealRequest = z.strictObject({ keyId: id, binding: ArtifactBinding, plaintext: z.base64() });
export const SnapshotOpenRequest = z.strictObject({ keyId: id, binding: ArtifactBinding, ciphertext: z.base64() });
export const SnapshotSealReply = z.strictObject({ keyId: id, ciphertext: z.base64() });
export const SnapshotOpenReply = z.strictObject({ plaintext: z.base64() });
export const SnapshotActiveReply = z.strictObject({ keyId: id });
