import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { access, lstat, open, realpath } from 'node:fs/promises';
import { dirname, isAbsolute, relative, resolve } from 'node:path';
import { requirePilot } from './g5-pilot-dispatch-config.ts';

function inside(root: string, candidate: string) {
  const delta = relative(root, candidate);
  return delta === '' || (!isAbsolute(delta) && delta !== '..' && !delta.startsWith('../'));
}

// `uid` is the owner the file and its parent must have: this process's UID by default. A caller passes another value only
// in a test, to prove a file held by a different UID is refused (I6d 5b-1).
export async function readHostCredential(path: string, forbiddenRoots: readonly string[], code: string,
  uid: number | undefined = process.getuid?.()) {
  requirePilot(uid !== undefined && isAbsolute(path) && resolve(path) === path && await realpath(path) === path
    && forbiddenRoots.every(root => !inside(root, path)), code);
  const directory = dirname(path);
  for (let component = directory; component !== dirname(component); component = dirname(component)) {
    requirePilot((await lstat(component)).isDirectory(), code);
  }
  const parent = await lstat(directory);
  requirePilot(parent.isDirectory() && parent.uid === uid && (parent.mode & 0o7777) === 0o700, code);
  const expected = await lstat(path);
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const actual = await fd.stat();
    const currentParent = await lstat(directory);
    requirePilot(expected.isFile() && actual.isFile() && actual.uid === uid && (actual.mode & 0o7777) === 0o600
      && actual.nlink === 1 && actual.size > 0 && actual.size <= 4096 && actual.dev === expected.dev && actual.ino === expected.ino
      && currentParent.dev === parent.dev && currentParent.ino === parent.ino && await realpath(path) === path, code);
    const bytes = Buffer.alloc(actual.size + 1);
    const { bytesRead } = await fd.read(bytes, 0, bytes.length, 0);
    requirePilot(bytesRead === actual.size, code);
    const value = Buffer.from(bytes.subarray(0, bytesRead));
    bytes.fill(0);
    return value;
  } finally {
    await fd.close();
  }
}

export async function hostOwnerGateOpen(
  path: string, forbiddenRoots: readonly string[], code: string, expectedState: 'open' | 'closed' = 'open',
) {
  const { state } = await readHostOwnerGate(path, forbiddenRoots, code);
  return state === expectedState;
}

// On a local filesystem with observable ctime changes, replacing and restoring any
// component changes its parent's ctime even if the original gate inode returns.
// Privileged mount/clock manipulation and filesystem rollback are outside this proof.
async function gatePathIdentity(path: string) {
  const components: string[][] = [];
  for (let component = path; ; component = dirname(component)) {
    const { dev, ino, ctimeNs } = await lstat(component, { bigint: true });
    components.push([dev.toString(), ino.toString(), ctimeNs.toString()]);
    if (component === dirname(component)) break;
  }
  return JSON.stringify(components);
}

export async function hostOwnerGateIdentity(path: string, forbiddenRoots: readonly string[], code: string) {
  requirePilot(isAbsolute(path) && resolve(path) === path && forbiddenRoots.every(root => !inside(root, path)), code);
  const before = await gatePathIdentity(path);
  const { state, identity } = await readHostOwnerGate(path, forbiddenRoots, code);
  requirePilot(await gatePathIdentity(path) === before, code);
  return { state, identity: createHash('sha256').update(JSON.stringify([before, identity])).digest('hex') };
}

async function readHostOwnerGate(path: string, forbiddenRoots: readonly string[], code: string) {
  const uid = process.getuid?.();
  requirePilot(uid !== undefined && uid !== 0 && isAbsolute(path) && resolve(path) === path
    && await realpath(path) === path && forbiddenRoots.every(root => !inside(root, path)), code);
  const runtimeCannotWrite = (target: string) => access(target, constants.W_OK).then(() => false, (error: NodeJS.ErrnoException) => {
    if (error.code === 'EACCES' || error.code === 'EPERM' || error.code === 'EROFS') return true;
    throw error;
  });
  const directory = dirname(path);
  const parent = await lstat(directory);
  requirePilot(parent.isDirectory() && parent.uid === 0 && (parent.mode & 0o7777) === 0o755, code);
  for (let component = directory; ; component = dirname(component)) {
    const stat = await lstat(component);
    requirePilot(stat.isDirectory() && stat.uid === 0 && (stat.mode & 0o022) === 0
      && await runtimeCannotWrite(component), code);
    if (component === dirname(component)) break;
  }
  const expected = await lstat(path);
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const actual = await fd.stat();
    const currentParent = await lstat(directory);
    requirePilot(expected.isFile() && actual.isFile() && actual.uid === 0 && (actual.mode & 0o7777) === 0o644
      && actual.nlink === 1 && actual.size <= 16 && actual.dev === expected.dev && actual.ino === expected.ino
      && currentParent.dev === parent.dev && currentParent.ino === parent.ino && await realpath(path) === path
      && await runtimeCannotWrite(path), code);
    const bytes = Buffer.alloc(17);
    const { bytesRead } = await fd.read(bytes, 0, bytes.length, 0);
    const current = await lstat(path);
    const content = bytes.subarray(0, bytesRead);
    const consistent = current.dev === actual.dev && current.ino === actual.ino && bytesRead === actual.size;
    return { state: consistent ? content.toString('utf8').trim() : undefined, identity: [
      actual.dev, actual.ino, actual.nlink, actual.size, actual.mtimeMs, actual.ctimeMs,
      current.mtimeMs, current.ctimeMs, createHash('sha256').update(content).digest('hex'),
    ] };
  } finally { await fd.close(); }
}
