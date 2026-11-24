import { spawn } from 'node:child_process';
import { accessSync, closeSync, constants, existsSync, fchownSync, fsyncSync, fstatSync, mkdirSync, openSync,
  statfsSync, symlinkSync, writeSync } from 'node:fs';
import { CLAUDE_TOKEN_MOUNT, CREDENTIAL_DIRECTORY, PROVIDER_AUTH_MOUNT, readClaudeToken, runClaudeWithToken } from './claude-token.ts';
import { PRE_TURN_AUTH_EXIT } from './pins.ts';
import { once } from 'node:events';
import { BRIDGE_PORT, bridge, PROXY_SOCKET, serveProxy } from './egress.ts';
import { createConnection } from 'node:net';

const [mode, ...args] = process.argv.slice(2);
const TMPFS_MAGIC = 0x01021994;
const MAX_CREDENTIAL_BYTES = 1024 * 1024;
const credentialFile = (name: string | undefined) => {
  if (name !== 'provider-auth' && name !== 'provider-token') throw new Error('invalid_credential_name');
  return `${CREDENTIAL_DIRECTORY}/${name}`;
};
const requireTmpfs = () => {
  if (Number(statfsSync(CREDENTIAL_DIRECTORY).type) !== TMPFS_MAGIC) throw new Error('credential_not_tmpfs');
};
const verifyCredential = (name: string) => {
  if (process.geteuid?.() !== 10001 || process.getegid?.() !== 10001) throw new Error('credential_probe_wrong_user');
  requireTmpfs();
  const file = credentialFile(name);
  const descriptor = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const value = fstatSync(descriptor);
    if (!value.isFile() || value.uid !== 10001 || value.gid !== 10001 || (value.mode & 0o7777) !== 0o600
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

if (mode === 'credential-hold') {
  requireTmpfs();
  setInterval(() => requireTmpfs(), 1000);
} else if (mode === 'credential-write') {
  if (process.geteuid?.() !== 0) throw new Error('credential_helper_not_root');
  requireTmpfs();
  const fd = openSync(credentialFile(args[0]), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    let size = 0;
    for await (const chunk of process.stdin) {
      size += (chunk as Buffer).length;
      if (size > MAX_CREDENTIAL_BYTES) throw new Error('credential_too_large');
      writeSync(fd, chunk as Buffer);
    }
    if (!fstatSync(fd).size) throw new Error('empty_credential');
    fchownSync(fd, 10001, 10001);
    fsyncSync(fd);
    const delivered = fstatSync(fd);
    if (delivered.uid !== 10001 || delivered.gid !== 10001 || delivered.size !== size) throw new Error('credential_write_mismatch');
  } finally {
    closeSync(fd);
  }
} else if (mode === 'credential-probe') {
  const value = verifyCredential(args[0] ?? '');
  process.stdout.write(JSON.stringify({ uid: value.uid, gid: value.gid, mode: value.mode & 0o7777, size: value.size }));
} else if (mode === 'proxy') {
  const [provider] = args;
  if (provider !== 'claude' && provider !== 'codex') throw new Error('invalid_provider');
  serveProxy(provider);
} else if (mode === 'probe') {
  const client = createConnection(PROXY_SOCKET);
  client.setTimeout(1500, () => client.destroy(new Error('egress_probe_timeout')));
  client.write('CONNECT forbidden.invalid:443 HTTP/1.1\r\n\r\n');
  const [reply] = await once(client, 'data') as [Buffer];
  client.destroy();
  if (!reply.toString('ascii').startsWith('HTTP/1.1 403 Forbidden\r\n')) throw new Error('egress_probe_failed');
} else if (mode === 'agent') {
  const [binary, ...argv] = args;
  if (binary !== 'codex' && binary !== 'claude') throw new Error('invalid_cli');
  let token: string | undefined;
  try {
    const credential = binary === 'claude' && existsSync(CLAUDE_TOKEN_MOUNT) ? 'provider-token' : 'provider-auth';
    verifyCredential(credential);
    if (credential === 'provider-token') token = readClaudeToken(CLAUDE_TOKEN_MOUNT);
    else accessSync(PROVIDER_AUTH_MOUNT, constants.R_OK);
  }
  catch { process.exit(PRE_TURN_AUTH_EXIT); }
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
  const child = spawn('timeout', ['-s', 'TERM', '-k', '3', '40', binary, ...argv], { stdio: 'inherit', env });
  try {
    const [code] = await once(child, 'exit') as [number | null];
    process.exitCode = code === PRE_TURN_AUTH_EXIT ? 1 : code ?? 124;
  } finally {
    // Entry exit terminates remaining descendants through the container PID namespace.
    process.exit(process.exitCode ?? 125);
  }
} else throw new Error('invalid_container_entrypoint');
