import { execFile } from 'node:child_process';
import { chmod, mkdir, symlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import type { Server } from 'node:net';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const checkout = fileURLToPath(new URL('../..', import.meta.url));

// I6d 5b-2B (review F-01): the reasoning process's release as installed, built by the release build's own compiler and
// config (`tsconfig.build.json`, the `build` script's chmod of the deployment module) into `<release>/dist/production`.
// The emit skips the type check only (`--noCheck`: the same bytes, the typecheck is `check:static`'s job), so the test
// runs before `npm run build` in `npm run check`. The release resolves its runtime dependencies from the checkout.
export async function buildReasoningRelease(release: string) {
  const compiled = join(release, 'dist/production');
  await mkdir(join(release, 'dist'), { recursive: true });
  await exec(process.execPath, [join(checkout, 'node_modules/typescript/bin/tsc'), '-p', join(checkout, 'tsconfig.build.json'),
    '--noCheck', '--outDir', compiled], { cwd: checkout, timeout: 120_000 });
  await chmod(join(compiled, 'src/entry/telegram-production-deployment.mjs'), 0o600);
  await writeFile(join(release, 'package.json'), '{"type":"module"}');
  await symlink(join(checkout, 'node_modules'), join(release, 'node_modules'));
  return { entry: join(compiled, 'src/entry'), persistence: join(compiled, 'src/persistence') };
}

// A peer that must never be reached: it accepts and counts every connection, then closes it.
export async function countingPeer(listen: (server: Server) => void) {
  const peer = { contacts: 0, server: createServer(socket => { peer.contacts += 1; socket.destroy(); }) };
  await new Promise<void>((resolve, reject) => {
    peer.server.once('error', reject);
    peer.server.once('listening', () => resolve());
    listen(peer.server);
  });
  return peer;
}

// A loopback port with nothing listening (bound, then released).
export async function closedLoopbackPort() {
  const server = createServer();
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  await new Promise<void>(resolve => server.close(() => resolve()));
  if (typeof address !== 'object' || address === null) throw new Error('no port');
  return address.port;
}
