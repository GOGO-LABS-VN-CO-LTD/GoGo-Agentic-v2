import { spawn } from 'node:child_process';
import { accessSync, closeSync, constants, existsSync, fchownSync, fsyncSync, fstatSync, mkdirSync, openSync,
  statfsSync, symlinkSync, writeSync } from 'node:fs';
import { CLAUDE_TOKEN_MOUNT, CREDENTIAL_DIRECTORY, PROVIDER_AUTH_MOUNT, readClaudeToken, runClaudeWithToken } from './claude-token.ts';
import { CUSTODY_CANARY_ENV, CUSTODY_CANARY_PROTOCOL, CUSTODY_CANARY_READY, G5_COLIMA_WORKTREE_OWNER, PRE_TURN_AUTH_EXIT } from './pins.ts';
import { once } from 'node:events';
import { BRIDGE_PORT, bridge, PROXY_SOCKET, serveProxy } from './egress.ts';
import { createConnection } from 'node:net';

const TMPFS_MAGIC = 0x01021994;
const MAX_CREDENTIAL_BYTES = 1024 * 1024;
const FORBIDDEN_STATUS_LINE = Buffer.from('HTTP/1.1 403 Forbidden\r\n');
type CredentialName = 'provider-auth' | 'provider-token';

function parseEntry([mode, ...args]: string[]) {
  const [value, ...argv] = args;
  switch (mode) {
    case 'credential-hold':
    case 'custody-canary-version':
    case 'probe':
      if (args.length !== 0) throw new Error('invalid_container_arity');
      return [mode] as const;
    case 'credential-write':
    case 'credential-probe':
      if (value !== 'provider-auth' && value !== 'provider-token') throw new Error('invalid_credential_name');
      if (argv.length > 1 || (argv.length === 1 && (argv[0] !== 'colima' || value !== 'provider-auth'))) {
        throw new Error('invalid_container_arity');
      }
      return [mode, value, argv[0] === 'colima'] as const;
    case 'proxy':
      if (args.length > 1) throw new Error('invalid_container_arity');
      if (value !== 'claude' && value !== 'codex') throw new Error('invalid_provider');
      return [mode, value] as const;
    case 'g5-agent':
      if (value !== 'codex') throw new Error('invalid_cli');
      return [mode, value, argv] as const;
    case 'agent':
      if (value !== 'claude' && value !== 'codex') throw new Error('invalid_cli');
      return [mode, value, argv] as const;
    default:
      throw new Error('invalid_container_entrypoint');
  }
}

async function probeProxy() {
  const client = createConnection(PROXY_SOCKET);
  try {
    client.setTimeout(1500, () => client.destroy(new Error('egress_probe_timeout')));
    client.write('CONNECT forbidden.invalid:443 HTTP/1.1\r\n\r\n');
    let matched = 0;
    for await (const chunk of client as AsyncIterable<Buffer>) {
      // Match only the fixed-length status line, even if headers arrive in the same chunk.
      const size = Math.min(chunk.length, FORBIDDEN_STATUS_LINE.length - matched);
      if (!chunk.subarray(0, size).equals(FORBIDDEN_STATUS_LINE.subarray(matched, matched + size))) break;
      matched += size;
      if (matched === FORBIDDEN_STATUS_LINE.length) return;
    }
    throw new Error('egress_probe_failed');
  } finally {
    client.destroy();
  }
}

const credentialFile = (name: CredentialName) => `${CREDENTIAL_DIRECTORY}/${name}`;
const requireTmpfs = () => {
  if (Number(statfsSync(CREDENTIAL_DIRECTORY).type) !== TMPFS_MAGIC) throw new Error('credential_not_tmpfs');
};
const credentialUser = (colima: boolean) => colima ? G5_COLIMA_WORKTREE_OWNER : { uid: 10001, gid: 10001 };
const verifyCredential = (name: CredentialName, colima = false) => {
  const { uid, gid } = credentialUser(colima);
  if (process.geteuid?.() !== uid || process.getegid?.() !== gid) throw new Error('credential_probe_wrong_user');
  requireTmpfs();
  const file = credentialFile(name);
  const descriptor = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const value = fstatSync(descriptor);
    if (!value.isFile() || value.uid !== uid || value.gid !== gid || (value.mode & 0o7777) !== 0o600
        || value.size <= 0 || value.size > MAX_CREDENTIAL_BYTES) throw new Error('unsafe_delivered_credential');
    try {
      const writable = openSync(file, constants.O_WRONLY | constants.O_APPEND | constants.O_NOFOLLOW);
      closeSync(writable);
      throw new Error('credential_mount_is_writable');
    } catch (error) {
      if (!['EROFS', 'EACCES', 'EPERM'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error;
    }
    return value;
  } finally {
    closeSync(descriptor);
  }
};

const [mode, value, argv] = parseEntry(process.argv.slice(2));
if (mode === 'credential-hold') {
  requireTmpfs();
  setInterval(() => requireTmpfs(), 1000);
} else if (mode === 'credential-write') {
  if (process.geteuid?.() !== 0) throw new Error('credential_helper_not_root');
  requireTmpfs();
  const { uid, gid } = credentialUser(argv);
  const fd = openSync(credentialFile(value), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    let size = 0;
    for await (const chunk of process.stdin) {
      size += (chunk as Buffer).length;
      if (size > MAX_CREDENTIAL_BYTES) throw new Error('credential_too_large');
      writeSync(fd, chunk as Buffer);
    }
    if (!fstatSync(fd).size) throw new Error('empty_credential');
    fchownSync(fd, uid, gid);
    fsyncSync(fd);
    const delivered = fstatSync(fd);
    if (delivered.uid !== uid || delivered.gid !== gid || delivered.size !== size) throw new Error('credential_write_mismatch');
  } finally {
    closeSync(fd);
  }
} else if (mode === 'credential-probe') {
  const stat = verifyCredential(value, argv);
  process.stdout.write(JSON.stringify({ uid: stat.uid, gid: stat.gid, mode: stat.mode & 0o7777, size: stat.size }));
} else if (mode === 'proxy') {
  serveProxy(value);
} else if (mode === 'probe') {
  await probeProxy();
} else if (mode === 'custody-canary-version') {
  process.stdout.write(CUSTODY_CANARY_PROTOCOL);
} else if (mode === 'agent' || mode === 'g5-agent') {
  const binary = value;
  const criticMode = process.env[CUSTODY_CANARY_ENV];
  const canary = criticMode === 'canary' && mode === 'agent' && binary === 'claude';
  const colima = mode === 'g5-agent' && process.geteuid?.() === G5_COLIMA_WORKTREE_OWNER.uid;
  let token: string | undefined;
  try {
    if (criticMode !== undefined && !canary) throw new Error('invalid_pilot_critic_mode');
    const credential = binary === 'claude' && existsSync(CLAUDE_TOKEN_MOUNT) ? 'provider-token' : 'provider-auth';
    if (canary && credential !== 'provider-token') throw new Error('unsafe_provider_login');
    const verified = verifyCredential(credential, colima);
    if (credential === 'provider-token') {
      token = readClaudeToken(CLAUDE_TOKEN_MOUNT, actual => {
        if (verified.dev !== actual.dev || verified.ino !== actual.ino || verified.gid !== actual.gid
            || verified.size !== actual.size) throw new Error('unsafe_delivered_credential');
      }, canary ? 'canary' : 'provider');
    } else accessSync(PROVIDER_AUTH_MOUNT, constants.R_OK);
  }
  catch { process.exit(PRE_TURN_AUTH_EXIT); }
  if (colima) process.umask(0o077);
  if (canary) {
    setInterval(() => {}, 1000);
    process.stdout.write(CUSTODY_CANARY_READY);
    await new Promise<never>(() => {});
  }
  const server = bridge();
  await once(server, 'listening');
  mkdirSync('/scratch/codex');
  mkdirSync('/scratch/claude');
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: '/scratch', CODEX_HOME: '/scratch/codex', CLAUDE_CONFIG_DIR: '/scratch/claude', HTTPS_PROXY: `http://127.0.0.1:${BRIDGE_PORT}`,
    HTTP_PROXY: `http://127.0.0.1:${BRIDGE_PORT}`, NO_PROXY: '' };
  delete env.CLAUDE_CODE_OAUTH_TOKEN;
  if (token !== undefined) {
    try {
      const { code, output, stderr } = await runClaudeWithToken(binary, argv, env, token);
      await Promise.all([
        new Promise<void>(resolve => process.stdout.write(output, () => resolve())),
        new Promise<void>(resolve => process.stderr.write(stderr, () => resolve())),
      ]);
      process.exit(code);
    } catch {
      process.exit(125);
    }
  }
  symlinkSync(PROVIDER_AUTH_MOUNT, binary === 'claude' ? '/scratch/claude/.credentials.json' : '/scratch/codex/auth.json');
  const child = mode === 'g5-agent' ? spawn(binary, argv, { stdio: 'inherit', env })
    : spawn('timeout', ['-s', 'TERM', '-k', '3', '40', binary, ...argv], { stdio: 'inherit', env });
  try {
    const [code] = await once(child, 'exit') as [number | null];
    process.exitCode = code === PRE_TURN_AUTH_EXIT ? 1 : code ?? 124;
  } finally {
    // Entry exit terminates remaining descendants through the container PID namespace.
    process.exit(process.exitCode ?? 125);
  }
}
