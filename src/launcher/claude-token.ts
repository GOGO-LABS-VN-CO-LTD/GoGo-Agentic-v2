import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';
import type { Stats } from 'node:fs';
import { MAX_OUTPUT_BYTES, PRE_TURN_AUTH_EXIT } from './pins.ts';

const MIN_TOKEN_BYTES = 32;
const MAX_TOKEN_FILE_BYTES = 4096;
export const CREDENTIAL_DIRECTORY = '/run/turn-login';
export const PROVIDER_AUTH_MOUNT = `${CREDENTIAL_DIRECTORY}/provider-auth`;
export const CLAUDE_TOKEN_MOUNT = `${CREDENTIAL_DIRECTORY}/provider-token`;

export function isClaudeTokenFile(stat: Stats, uid: number | undefined) {
  return stat.isFile() && uid !== 0 && stat.uid === uid && (stat.mode & 0o7777) === 0o600
    && stat.size >= MIN_TOKEN_BYTES && stat.size <= MAX_TOKEN_FILE_BYTES;
}

export function readClaudeToken(file: string) {
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  const buffer = Buffer.alloc(MAX_TOKEN_FILE_BYTES + 1);
  try {
    if (!isClaudeTokenFile(fstatSync(fd), process.getuid?.())) throw new Error('unsafe_provider_login');
    let size = 0;
    while (size < buffer.length) {
      const count = readSync(fd, buffer, size, buffer.length - size, null);
      if (!count) break;
      size += count;
    }
    const token = buffer.toString('latin1', 0, size).replace(/\r?\n$/, '');
    if (size > MAX_TOKEN_FILE_BYTES || token.length < MIN_TOKEN_BYTES || /[^!-~]/.test(token)) {
      throw new Error('unsafe_provider_login');
    }
    return token;
  } finally {
    buffer.fill(0);
    closeSync(fd);
  }
}

// Buffer both streams until close so a credential split across chunks is also removed.
export async function runClaudeWithToken(binary: string, argv: string[], env: NodeJS.ProcessEnv, token: string) {
  const child = spawn(binary, argv, {
    stdio: ['inherit', 'pipe', 'pipe'], env: { ...env, CLAUDE_CODE_OAUTH_TOKEN: token },
  });
  const stdout: Buffer[] = [];
  const stderr: Buffer[] = [];
  let size = 0;
  let timedOut = false;
  const collect = (chunks: Buffer[]) => (chunk: Buffer) => {
    size += chunk.length;
    if (size > MAX_OUTPUT_BYTES) child.kill('SIGKILL');
    else chunks.push(chunk);
  };
  child.stdout.on('data', collect(stdout));
  child.stderr.on('data', collect(stderr));
  const deadline = setTimeout(() => {
    timedOut = true;
    child.kill('SIGTERM');
  }, 40_000);
  const kill = setTimeout(() => child.kill('SIGKILL'), 43_000);
  try {
    const [code] = await once(child, 'close') as [number | null];
    if (timedOut || size > MAX_OUTPUT_BYTES) return { code: 124, output: '', stderr: '' };
    const escaped = JSON.stringify(token).slice(1, -1);
    const scrub = (chunks: Buffer[]) => Buffer.concat(chunks).toString('utf8')
      .replaceAll(escaped, '[redacted]').replaceAll(token, '[redacted]');
    return { code: code === PRE_TURN_AUTH_EXIT ? 1 : code ?? 124, output: scrub(stdout), stderr: scrub(stderr) };
  } finally {
    clearTimeout(deadline);
    clearTimeout(kill);
  }
}
