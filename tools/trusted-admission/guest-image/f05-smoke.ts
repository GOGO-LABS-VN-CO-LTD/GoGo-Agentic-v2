import { execFileSync, spawnSync } from 'node:child_process';
import { accessSync, constants, existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { f05SmokeCases, f05SmokeTitle } from './f05-smoke-gate.ts';
import { composeImages, composeVersion, dockerfileBases, f05ModelsManifest, readLock, sha256 } from './lock.ts';

// #580 PR 1 (design A2-A4, PR-sequence step 1): the protected disconnected smoke. Self-acceptance boots the built
// image with no NIC and runs this as admission from the protected develop checkout (root-owned, read-only). It
// builds both F-05 targets, verifies the model cache and exercises Compose; the full gate needs the B1 PostgreSQL
// fixture and is qualified by `integration-cognee` in B1, not here.

export type SmokeStep = (t: TestContext) => void | Promise<void>;
type Case = (typeof f05SmokeCases)[number];

const caseTimeout = 120_000;
const buildTimeout = 900_000;
// Below the 30-minute guest cap per boot, so a hung step fails here with a TAP line instead of a QEMU timeout.
const suiteTimeout = 1_500_000;

/** One named suite, its cases as direct subtests in the fixed order the smoke gate requires. */
export function registerSmoke(steps: Record<Case, SmokeStep>, after: () => void = () => undefined) {
  void test(f05SmokeTitle, { timeout: suiteTimeout }, async t => {
    t.after(after);
    for (const name of f05SmokeCases) {
      await t.test(name, { timeout: name === f05SmokeCases[4] ? buildTimeout : caseTimeout }, async sub => {
        const started = performance.now();
        await steps[name](sub);
        sub.diagnostic(`elapsed_ms=${Math.round(performance.now() - started)}`);
      });
    }
  });
}

/** Routes of the guest's own network namespace (IPv4 and IPv6) that leave through anything but loopback. */
export function externalRoutes(ipv4: string, ipv6: string): string[] {
  const v4 = ipv4.split('\n').slice(1).filter(line => line.trim() !== '').map(line => line.split(/\s+/)[0] ?? '');
  const v6 = ipv6.split('\n').filter(line => line.trim() !== '').map(line => line.trim().split(/\s+/).at(-1) ?? '');
  return [...v4, ...v6].filter(device => device !== 'lo');
}

/** The first subordinate id of `user` in /etc/subuid or /etc/subgid format. */
export function subordinateStart(text: string, user: string): number {
  const entries = text.split('\n').filter(line => line.startsWith(`${user}:`));
  const match = entries.length === 1 ? /^[^:]+:(\d+):(\d+)$/.exec(entries[0] ?? '') : null;
  if (!match || Number(match[2]) < 65536) throw new Error(`Expected one subordinate range of at least 65536 for ${user}`);
  return Number(match[1]);
}

/** Rootless mapping: container id 0 is the daemon user, container id n > 0 is subordinate start + n - 1. */
export function hostId(start: number, containerId: number): number {
  if (!Number.isInteger(containerId) || containerId < 1) throw new Error('Only non-root container ids map to subordinate ids');
  return start + containerId - 1;
}

/** `key=value` lines written by run-oracle.sh (images.env, stack.env). */
export function readEnv(text: string): Map<string, string> {
  const entries = text.split('\n').filter(line => line !== '').map(line => {
    const at = line.indexOf('=');
    if (at < 1) throw new Error('Malformed env line');
    return [line.slice(0, at), line.slice(at + 1)] as const;
  });
  const env = new Map(entries);
  if (env.size !== entries.length) throw new Error('Duplicate env key');
  return env;
}

function required(env: Map<string, string>, key: string, pattern: RegExp): string {
  const value = env.get(key);
  if (value === undefined || !pattern.test(value)) throw new Error(`${key} is missing or malformed`);
  return value;
}

const tail = (text: string | Buffer | undefined) => String(text ?? '').slice(-2000);

function run(command: string, args: string[], options: { cwd: string; timeout?: number | undefined }): string {
  const result = spawnSync(command, args, { cwd: options.cwd, encoding: 'utf8', timeout: options.timeout ?? caseTimeout,
    maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
  if (result.error) throw new Error(`${command} ${args[0] ?? ''} failed to run: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`${command} ${args.slice(0, 2).join(' ')} exited ${result.status}: ${tail(result.stderr)}`);
  }
  return result.stdout;
}

function realSteps(root: string): { steps: Record<Case, SmokeStep>; cleanup: () => void } {
  const f05 = join(root, 'deploy/cognee/f05');
  const oracle = (args: string[], timeout?: number) => run('bash', [join(f05, 'run-oracle.sh'), ...args], { cwd: root, timeout });
  const docker = (args: string[], timeout?: number) => run('docker', args, { cwd: root, timeout });
  const lock = readLock(join(root, 'tools/trusted-admission/guest-image/inputs.lock.json'));
  const manifestSha = sha256(readFileSync(join(root, f05ModelsManifest)));
  const modelsDir = `/opt/gogo/f05/models/${manifestSha}`;
  // Fresh admission-owned scratch outside the checkout: build output, run PKI, logs and ports.
  const scratch = mkdtempSync(join(homedir(), 'f05-smoke-'));
  const build = join(scratch, 'build');
  const runDir = join(scratch, 'run');
  let images: Map<string, string> | undefined;
  let project: string | undefined;
  let created = false;
  let down = false;

  const projectFilter = () => {
    if (!project) throw new Error('No Compose project');
    return `label=com.docker.compose.project=${project}`;
  };
  const steps: Record<Case, SmokeStep> = {
    'F-05 smoke: the guest has no network route': () => {
      const ipv6 = existsSync('/proc/net/ipv6_route') ? readFileSync('/proc/net/ipv6_route', 'utf8') : '';
      const routes = externalRoutes(readFileSync('/proc/net/route', 'utf8'), ipv6);
      if (routes.length) throw new Error(`Routes outside loopback: ${routes.join(', ')}`);
    },
    'F-05 smoke: python3, openssl and docker compose run as admission': t => {
      if (process.getuid?.() !== 1000) throw new Error('The smoke runs as admission (uid 1000)');
      const python = run('python3', ['-I', '-c', 'import platform; print(platform.python_version())'], { cwd: root }).trim();
      if (!/^3\.\d+\.\d+$/.test(python)) throw new Error(`python3 reported ${python}`);
      const openssl = run('openssl', ['version'], { cwd: root }).trim();
      if (!/^OpenSSL 3\./.test(openssl)) throw new Error(`openssl reported ${openssl}`);
      const compose = docker(['compose', 'version', '--short']).trim().replace(/^v/, '');
      if (compose !== composeVersion(lock)) throw new Error(`docker compose ${compose} is not the locked ${composeVersion(lock)}`);
      t.diagnostic(`python3 ${python}; ${openssl}; docker compose ${compose}`);
    },
    'F-05 smoke: the root-owned model cache named by models.json verifies and a missing cache fails': () => {
      if (lock.f05.models.sha256 !== manifestSha) throw new Error('The checkout models.json is not the locked manifest');
      const info = statSync(modelsDir);
      if (!info.isDirectory() || info.uid !== 0 || (info.mode & 0o022) !== 0) throw new Error('Model cache is not root-owned 0755');
      let writable = true;
      try { accessSync(modelsDir, constants.W_OK); } catch { writable = false; }
      if (writable) throw new Error('Admission can write the model cache');
      const verified = oracle(['models', modelsDir]);
      if (verified !== `F05 models: verify ok (${lock.f05.models.files} files, manifest ${manifestSha})\n`) {
        throw new Error(`Unexpected model verification: ${verified}`);
      }
      // Fetching is an explicit connected step: a missing directory fails and nothing is created.
      const absent = join(scratch, 'absent-models');
      const missing = spawnSync('bash', [join(f05, 'run-oracle.sh'), 'models', absent], { cwd: root, encoding: 'utf8', timeout: caseTimeout });
      if (missing.status === 0 || existsSync(absent)) throw new Error('A missing model cache did not fail');
    },
    'F-05 smoke: the four F-05 images are local by pinned digest for linux/amd64': () => {
      const refs = [...new Set([...dockerfileBases(readFileSync(join(f05, 'Dockerfile'), 'utf8')),
        ...composeImages(readFileSync(join(f05, 'compose.yml'), 'utf8'))])];
      if (refs.length !== 4) throw new Error(`Expected 4 pinned F-05 images, found ${refs.length}`);
      for (const ref of refs) {
        const [digests = '', platform] = docker(['image', 'inspect', '--format', '{{json .RepoDigests}}|{{.Os}}/{{.Architecture}}', ref])
          .trim().split('|');
        const want = `${ref.slice(0, ref.indexOf(':'))}@${ref.slice(ref.indexOf('@') + 1)}`;
        if (!(JSON.parse(digests) as string[]).includes(want) || platform !== 'linux/amd64') {
          throw new Error(`${ref} is not local as ${want} linux/amd64`);
        }
      }
    },
    'F-05 smoke: both targets build offline with no cache and no pull': t => {
      oracle(['build', build], buildTimeout);
      const env = readEnv(readFileSync(join(build, 'images.env'), 'utf8'));
      const gate = required(env, 'gate_image', /^sha256:[0-9a-f]{64}$/);
      const collector = required(env, 'collector_image', /^sha256:[0-9a-f]{64}$/);
      required(env, 'platform', /^linux\/amd64$/);
      images = env;
      t.diagnostic(`gate_image=${gate} collector_image=${collector}`);
    },
    'F-05 smoke: per-run PKI and secrets generate as admission outside the checkout': () => {
      if (`${runDir}/`.startsWith(`${root}/`)) throw new Error('Run directory is inside the checkout');
      oracle(['pki', runDir]);
      for (const file of ['pki/gate.crt', 'pki/gate.key', 'pki/receiver-ca.crt', 'pki/broker-ca.crt', 'pki/admin-ca.crt',
        'pki/admission.pub', 'secrets/pg-admin-password', 'secrets/gate-dsn']) {
        if (!statSync(join(runDir, file)).isFile()) throw new Error(`PKI file missing: ${file}`);
      }
      for (const key of ['receiver-a', 'receiver-b', 'broker', 'operator', 'admission']) {
        const mode = statSync(join(runDir, 'host', `${key}.key`)).mode & 0o777;
        if (mode !== 0o400) throw new Error(`host/${key}.key is ${mode.toString(8)}`);
      }
      const stack = readEnv(readFileSync(join(runDir, 'stack.env'), 'utf8'));
      const id = required(stack, 'F05_RUN_ID', /^\d{8}T\d{6}Z-\d+$/);
      project = `gogo-f05-${id.toLowerCase()}`;
    },
    'F-05 smoke: Compose config and create resolve every service offline in a unique project': t => {
      if (!images) throw new Error('No built images');
      created = true;
      oracle(['create', runDir, join(build, 'images.env'), modelsDir]);
      const services = docker(['ps', '-a', '--filter', projectFilter(), '--format', '{{.Label "com.docker.compose.service"}}'])
        .trim().split('\n').sort();
      if (services.join(',') !== 'cognee-gate,collector,front,postgres') throw new Error(`Created services: ${services.join(',')}`);
      t.diagnostic(`project=${project}`);
    },
    'F-05 smoke: rootless UID mapping lets the collector write its log and the gate read PKI and models': t => {
      if (!images) throw new Error('No built images');
      const uidStart = subordinateStart(readFileSync('/etc/subuid', 'utf8'), 'admission');
      const gidStart = subordinateStart(readFileSync('/etc/subgid', 'utf8'), 'admission');
      const confined = ['run', '--rm', '--pull', 'never', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges:true'];
      // The collector UID 2000 (group 1000) creates its log exclusively in the per-run directory, as compose.yml mounts it.
      docker([...confined, '--user', '2000:1000', '--volume', `${join(runDir, 'collector')}:/var/log/f05`,
        '--entrypoint', 'python', required(images, 'collector_image', /^sha256:/), '-I', '-c',
        "import os; fd = os.open('/var/log/f05/uid-probe', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640); os.write(fd, b'f05'); os.close(fd)"]);
      const probe = statSync(join(runDir, 'collector', 'uid-probe'));
      if (probe.uid !== hostId(uidStart, 2000) || probe.gid !== hostId(gidStart, 1000) || probe.size !== 3) {
        throw new Error(`Collector log is ${probe.uid}:${probe.gid}, expected ${hostId(uidStart, 2000)}:${hostId(gidStart, 1000)}`);
      }
      // The gate's image user reads its PKI and the model stamp through read-only mounts and cannot write them.
      const gate = docker([...confined, '--volume', `${modelsDir}:/models:ro`, '--volume', `${join(runDir, 'pki')}:/run/f05-pki:ro`,
        '--entrypoint', 'python', required(images, 'gate_image', /^sha256:/), '-I', '-c', [
          'import os, sys',
          'key = open("/run/f05-pki/gate.key", "rb").read()',
          'stamp = open("/models/f05-models.sha256", encoding="ascii").read()',
          'denied = 0',
          'for path in ("/models/probe", "/run/f05-pki/probe"):',
          '    try: open(path, "x").close()',
          '    except OSError: denied += 1',
          'print(os.getuid(), len(key) > 0, stamp, denied)',
        ].join('\n')]).trim().split(' ');
      const [uid = '', keyRead, stamp, denied] = gate;
      if (uid === '0' || !/^\d+$/.test(uid) || keyRead !== 'True' || stamp !== manifestSha || denied !== '2') {
        throw new Error(`Gate mount probe returned ${gate.join(' ')}`);
      }
      t.diagnostic(`collector ${probe.uid}:${probe.gid}; gate uid ${uid}`);
    },
    'F-05 smoke: down removes the project containers, volumes and network': () => {
      down = true;
      oracle(['down', runDir]);
      for (const kind of ['container', 'volume', 'network']) {
        const left = docker([kind, 'ls', ...(kind === 'container' ? ['-a'] : []), '-q', '--filter', projectFilter()]).trim();
        if (left) throw new Error(`${kind} left after down: ${left.split('\n').length}`);
      }
    },
  };
  const cleanup = () => {
    // Failure path: the project's containers, volumes and network go even when a case stopped the run.
    if (created && !down) {
      try { execFileSync('bash', [join(f05, 'run-oracle.sh'), 'down', runDir], { cwd: root, stdio: 'ignore', timeout: caseTimeout }); }
      catch { /* the failing case already reports the run */ }
    }
    // Best effort: the boot is a throwaway -snapshot overlay; the checked teardown is the Compose project above.
    try { rmSync(scratch, { recursive: true, force: true }); } catch { /* collector-owned files may stay */ }
  };
  return { steps, cleanup };
}

if (import.meta.main) {
  const { steps, cleanup } = realSteps(resolve(import.meta.dirname, '../../..'));
  registerSmoke(steps, cleanup);
}
