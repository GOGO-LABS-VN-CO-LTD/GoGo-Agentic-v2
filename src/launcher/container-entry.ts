import { spawn } from 'node:child_process';
import { accessSync, constants, existsSync, mkdirSync, symlinkSync } from 'node:fs';
import { CLAUDE_TOKEN_MOUNT, readClaudeToken, runClaudeWithToken } from './claude-token.ts';
import { PRE_TURN_AUTH_EXIT } from './pins.ts';
import { once } from 'node:events';
import { BRIDGE_PORT, bridge, PROXY_SOCKET, serveProxy } from './egress.ts';
import { createConnection } from 'node:net';

const [mode, ...args] = process.argv.slice(2);
if (mode === 'proxy') {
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
    if (binary === 'claude' && existsSync(CLAUDE_TOKEN_MOUNT)) token = readClaudeToken(CLAUDE_TOKEN_MOUNT);
    else accessSync('/provider-auth', constants.R_OK);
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
  symlinkSync('/provider-auth', binary === 'claude' ? '/scratch/claude/.credentials.json' : '/scratch/codex/auth.json');
  const child = spawn('timeout', ['-s', 'TERM', '-k', '3', '40', binary, ...argv], { stdio: 'inherit', env });
  try {
    const [code] = await once(child, 'exit') as [number | null];
    process.exitCode = code === PRE_TURN_AUTH_EXIT ? 1 : code ?? 124;
  } finally {
    // Entry exit terminates remaining descendants through the container PID namespace.
    process.exit(process.exitCode ?? 125);
  }
} else throw new Error('invalid_container_entrypoint');
