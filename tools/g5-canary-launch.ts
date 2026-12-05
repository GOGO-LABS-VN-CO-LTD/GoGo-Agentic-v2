import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { canonicalDigest } from '../src/contracts/digests.ts';
import { ProductSchema } from '../src/contracts/scope.ts';
import type { Product } from '../src/contracts/scope.ts';
import { createPilotCriticRuntime } from '../src/entry/g5-pilot-planning-services.ts';
import { CUSTODY_CANARY_MAX_MS } from '../src/launcher/pins.ts';
import { exactPath } from '../src/launcher/snapshot.ts';

const timeout = z.int().min(1).max(CUSTODY_CANARY_MAX_MS);
const cliSettings = z.object({
  G5_CANARY_SCOPE: z.string().transform((value): unknown => JSON.parse(value)).pipe(ProductSchema),
  G5_CANARY_TENANT_ROOT: z.string().min(1),
  G5_CANARY_WORKTREE_ROOT: z.string().min(1),
  G5_CANARY_REPOSITORY: z.string().min(1),
  G5_CANARY_MARKER_FILE: z.string().min(1),
  G5_CANARY_DONE_DIRECTORY: z.string().min(1),
  G5_CANARY_TIMEOUT_MS: z.string().regex(/^\d+$/u).transform(Number).pipe(timeout).optional(),
});

function absent(error: unknown) {
  return (error as NodeJS.ErrnoException).code === 'ENOENT';
}

export async function runG5Canary(scope: Product, runtime: Pick<Awaited<ReturnType<typeof createPilotCriticRuntime>>, 'reconcile'>,
  options: { doneDirectory: string; timeoutMs: number; signal: AbortSignal;
    onReady: (ready: { nonce: string; doneFile: string }) => void }) {
  const nonce = randomUUID();
  const deadline = AbortSignal.timeout(timeout.parse(options.timeoutMs));
  const stop = new AbortController();
  const signal = AbortSignal.any([options.signal, deadline, stop.signal]);
  const interrupted = () => options.signal.aborted ? 'interrupted' : deadline.aborted ? 'timeout' : 'failed';
  const tenant = canonicalDigest(scope);
  const turn = { provider: 'claude' as const, tenant, request: nonce, nonce };
  const directory = await exactPath(options.doneDirectory);
  const directoryStat = await lstat(directory);
  if (!directoryStat.isDirectory() || directoryStat.uid !== process.getuid?.() || (directoryStat.mode & 0o7777) !== 0o700) {
    throw new Error('unsafe_canary_done_directory');
  }
  const doneFile = join(directory, nonce + '.done');
  const launcher = await runtime.reconcile(signal);
  const prepared = await launcher.prepare(turn, 'challenger', '', 'Pilot critic custody canary.', signal);
  const lease = { attemptId: nonce, leaseId: nonce, leaseEpoch: 0 };
  const checkLease = (active: AbortSignal) => {
    active.throwIfAborted();
    // The launcher holds the process-exclusive inventory lock. Every dispatch checks this invocation's record.
    const record = launcher.inventory.read(nonce);
    if (!record || record.attemptId !== lease.attemptId || record.leaseId !== lease.leaseId
        || record.leaseEpoch !== lease.leaseEpoch || record.tenant !== tenant || record.request !== nonce
        || record.phase === 'released' || record.phase === 'quarantined') throw new Error('canary_custody_fence_lost');
    return Promise.resolve();
  };
  let markReady!: () => void;
  const ready = new Promise<void>(resolve => { markReady = resolve; });
  let announced = false;
  const operatorDone = ready.then(async () => {
    signal.throwIfAborted();
    if (await lstat(doneFile).then(() => true, error => { if (!absent(error)) throw error; return false; })) {
      throw new Error('canary_done_file_exists');
    }
    signal.throwIfAborted();
    options.onReady({ nonce, doneFile });
    announced = true;
    for (;;) {
      signal.throwIfAborted();
      const file = await open(doneFile, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
        .catch(error => { if (!absent(error)) throw error; });
      if (file) {
        try {
          const stat = await file.stat();
          if (!stat.isFile() || stat.uid !== process.getuid?.() || stat.size !== nonce.length) {
            throw new Error('invalid_canary_done_file');
          }
          const bytes = Buffer.alloc(nonce.length + 1);
          const { bytesRead } = await file.read(bytes, 0, bytes.length, 0);
          if (bytesRead !== nonce.length || !bytes.subarray(0, bytesRead).equals(Buffer.from(nonce))) {
            throw new Error('invalid_canary_done_file');
          }
          signal.throwIfAborted();
          return { kind: 'done' } as const;
        } finally {
          await file.close();
        }
      }
      await delay(100, undefined, { signal });
    }
  }).catch(() => ({ kind: 'failed' } as const));
  const attached = prepared.start({ ...lease, checkLease }, signal, markReady)
    .then(result => ({ kind: 'exit', result } as const), () => ({ kind: 'failed' } as const));
  const event = await Promise.race([attached, operatorDone]);
  stop.abort();
  // Cleanup waits for start. Abort and join the attach client before entering it.
  const exit = await attached;
  const clean = await prepared.cleanup().catch(() => false);
  const record = launcher.inventory.read(nonce);
  const verified = clean && record?.phase === 'released' && Object.values(record.verifiedRemoval).every(Boolean);
  let outcome: 'done' | 'timeout' | 'interrupted' | 'auth' | 'failed' | 'quarantined' | 'drain_unconfirmed';
  if (!clean) outcome = record?.phase === 'quarantined' ? 'quarantined' : 'drain_unconfirmed';
  else if (event.kind === 'done' && exit.kind === 'exit' && exit.result.canaryAttachStopped && verified) {
    outcome = options.signal.aborted ? 'interrupted' : 'done';
  } else if (event.kind === 'exit' && event.result.preTurnRefusal === 'auth') outcome = 'auth';
  else outcome = interrupted();
  return {
    nonce, outcome, ready: announced, verifiedRemoval: verified ? record.verifiedRemoval : null,
    volumeName: record?.volumeName ?? null, agentId: record?.agentId ?? null,
    helperId: record?.helperId ?? null, holderId: record?.holderId ?? null,
  };
}

async function main() {
  const stop = new AbortController();
  const interrupt = () => stop.abort();
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', interrupt);
  try {
    const config = cliSettings.parse(process.env);
    const scope = config.G5_CANARY_SCOPE;
    const runtime = await createPilotCriticRuntime(scope, {
      tenantRoot: config.G5_CANARY_TENANT_ROOT, worktreeRoot: config.G5_CANARY_WORKTREE_ROOT,
      repository: config.G5_CANARY_REPOSITORY,
    }, { tokenFile: config.G5_CANARY_MARKER_FILE, mode: 'canary' });
    const result = await runG5Canary(scope, runtime, {
      doneDirectory: config.G5_CANARY_DONE_DIRECTORY, timeoutMs: config.G5_CANARY_TIMEOUT_MS ?? 120_000,
      signal: stop.signal,
      onReady: ready => process.stdout.write(JSON.stringify({ status: 'ready', ...ready }) + '\n'),
    });
    process.stdout.write(JSON.stringify(result) + '\n');
    process.exitCode = result.outcome === 'done' ? 0 : 1;
  } catch {
    process.stderr.write('canary_setup_failed\n');
    process.exitCode = 1;
  } finally {
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', interrupt);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
