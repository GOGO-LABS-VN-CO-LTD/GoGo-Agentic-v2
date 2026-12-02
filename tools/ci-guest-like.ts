import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { z } from 'zod';
import { hash, policySchema, sha } from './trusted-admission/contract.ts';
import { observeSuite } from './trusted-admission/gate.ts';
import { requireObservation } from './trusted-admission/verify.ts';

const checkout = '/checkout';
const platform = 'linux/amd64';
const admissionEnv = [
  'PATH=/usr/local/bin:/usr/bin:/bin', 'HOME=/home/admission',
  'GIT_CONFIG_NOSYSTEM=1', 'GIT_CONFIG_GLOBAL=/dev/null',
  'GIT_CONFIG_COUNT=1', 'GIT_CONFIG_KEY_0=safe.directory', `GIT_CONFIG_VALUE_0=${checkout}`,
  'XDG_RUNTIME_DIR=/run/user/1000', 'DOCKER_HOST=unix:///run/user/1000/docker.sock',
  'V2_DOCKER_HOST=unix:///run/user/1000/docker.sock', 'TESTCONTAINERS_RYUK_DISABLED=true',
  'NPM_CONFIG_IGNORE_SCRIPTS=true',
];
// The mounted HOME is empty. npm rejects using one path for both user and global config.
const installEnv = ['NPM_CONFIG_CACHE=/cache', 'NPM_CONFIG_LOGS_MAX=0', 'NPM_CONFIG_GLOBALCONFIG=/dev/null'];
const installOptions = ['--ignore-scripts', '--no-audit', '--no-fund'];

type Container = { image: string; source: string; modules: string; dist: string; cache: string; home: string };

function bind(source: string, target: string, readOnly: boolean) {
  return ['--mount', `type=bind,src=${source},dst=${target}${readOnly ? ',readonly' : ''}`];
}

function containerArgs(config: Container, stage: 'cache' | 'install' | 'slot', command: string[]) {
  const warm = stage === 'cache';
  const slot = stage === 'slot';
  return [
    'run', '--rm', `--platform=${platform}`, `--network=${warm ? 'bridge' : 'none'}`, '--pull=never',
    '--read-only', '--user', '1000:1000', '--cap-drop=ALL', '--security-opt=no-new-privileges',
    '--ipc=none', '--tmpfs', '/tmp:rw,nosuid,nodev,mode=1777',
    '--workdir', checkout, '--entrypoint', '/usr/bin/env',
    ...bind(config.source, checkout, true),
    ...bind(config.home, '/home/admission', true),
    ...bind(config.modules, `${checkout}/node_modules`, slot),
    ...(warm ? [] : bind(config.dist, `${checkout}/dist`, false)),
    ...(slot ? [] : bind(config.cache, '/cache', !warm)),
    config.image, '-i', ...admissionEnv, ...(slot ? [] : installEnv), ...command,
  ];
}

export function guestInstallArgs(config: Container) {
  return containerArgs(config, 'install', ['npm', 'ci', '--offline', ...installOptions]);
}

export function guestSlotArgs(config: Container, script: string) {
  return containerArgs(config, 'slot', ['npm', '--ignore-scripts', 'run', '--silent', script]);
}

function run(tool: string, args: string[]) {
  execFileSync(tool, args, { stdio: 'inherit' });
}

function git(cwd: string, args: string[]) {
  return execFileSync('git', args, {
    cwd, encoding: 'utf8', env: { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' },
  }).trim();
}

function stageCheckout(candidate: string, source: string, head: string) {
  mkdirSync(source, { mode: 0o755 });
  git(source, ['init', '--quiet', '--template=']);
  // Fetch objects locally without carrying the runner checkout's config, hooks or credentials.
  git(source, ['-c', 'protocol.file.allow=always', 'fetch', '--quiet', '--no-tags', '--depth=1', candidate, head]);
  git(source, ['checkout', '--quiet', '--detach', head]);
  const files = git(source, ['ls-files', '--stage', '-z']).split('\0');
  if (files.some(file => file && !/^100(?:644|755) /.test(file)) ||
      git(source, ['ls-files', '--', 'dist', 'node_modules'])) {
    throw new Error('Candidate tracks a symlink, submodule or reserved mount path');
  }
  mkdirSync(join(source, 'node_modules'));
  mkdirSync(join(source, 'dist'));
}

function docker(stage: string, args: string[]) {
  const result = spawnSync('docker', args, { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  // Prefix subprocess lines so candidate output cannot become Actions commands.
  for (const output of [result.stdout, result.stderr]) {
    if (output) console.log(output.trimEnd().replace(/^/gm, `[${stage}] `));
  }
  if (result.error || result.status !== 0) {
    throw new Error(`${stage} failed (${result.error?.message ?? result.signal ?? `exit=${result.status}`})`);
  }
  return result.stdout;
}

const inputsSchema = z.object({
  node: z.object({ version: z.string().regex(/^v\d+\.\d+\.\d+$/), npm: z.string().regex(/^\d+\.\d+\.\d+$/) }),
  images: z.array(z.object({ source: z.string(), ref: z.string(), amd64: z.string().regex(/^sha256:[a-f0-9]{64}$/) })),
  npmLocks: z.array(z.string()),
  npmRegistry: z.literal('https://registry.npmjs.org/'),
});

function readJson(directory: string, path: string): unknown {
  return JSON.parse(readFileSync(join(directory, path), 'utf8'));
}

function main(protectedPath: string, candidatePath: string, head: string) {
  const trusted = resolve(protectedPath);
  const candidate = resolve(candidatePath);
  if (git(candidate, ['rev-parse', 'HEAD']) !== sha.parse(head)) throw new Error('Candidate checkout SHA mismatch');
  const admission = join(trusted, 'tools/trusted-admission');
  const { roster } = policySchema.parse(readJson(admission, 'policy.json'));
  const lock = inputsSchema.parse(readJson(admission, 'guest-image/inputs.lock.json'));
  const nodeImage = lock.images.find(image => image.source === 'src/launcher/pins.ts NODE_BASE');
  if (!nodeImage?.ref.startsWith(`node:${lock.node.version.slice(1)}-alpine@sha256:`)) {
    throw new Error('BLOCKED: no pinned linux/amd64 Node runtime');
  }
  const image = `node@${nodeImage.amd64}`;
  console.log(`candidate=${head} protected=${git(trusted, ['rev-parse', 'HEAD'])} image=${image}`);

  // The locked input is the only candidate file used during online cache preparation.
  const packageLock = join(candidate, 'package-lock.json');
  if (!lock.npmLocks.includes(hash(readFileSync(packageLock)))) {
    throw new Error('BLOCKED: package-lock.json has no approved input pin');
  }

  const work = mkdtempSync(join(realpathSync(tmpdir()), 'ci-guest-like-'));
  const config = {
    image, source: join(work, 'source'), modules: join(work, 'modules'), dist: join(work, 'dist'),
    cache: join(work, 'cache'), home: join(work, 'home'),
  };
  try {
    stageCheckout(candidate, config.source, head);
    const manifest = join(work, 'manifest');
    const warmModules = join(work, 'warm-modules');
    for (const path of [manifest, config.home, config.modules, config.dist, config.cache, warmModules]) {
      mkdirSync(path, { mode: 0o755 });
    }
    mkdirSync(join(manifest, 'node_modules'));
    copyFileSync(join(trusted, 'package.json'), join(manifest, 'package.json'));
    copyFileSync(packageLock, join(manifest, 'package-lock.json'));
    run('sudo', ['-n', 'chown', '-R', '0:0', config.source, config.home, manifest]);
    run('sudo', ['-n', 'chown', '1000:1000', config.modules, config.dist, config.cache, warmModules]);

    run('docker', ['pull', `--platform=${platform}`, image]);
    docker('cache', containerArgs({ ...config, source: manifest, modules: warmModules }, 'cache', [
      'npm', 'ci', ...installOptions, `--registry=${lock.npmRegistry}`,
    ]));
    docker('install', guestInstallArgs(config));
    run('sudo', ['-n', 'chown', '-hR', '0:0', config.modules]);

    let unsuccessful = false;
    for (const gate of roster) {
      // All current TAP slots start Docker services. A host socket would bypass the guest boundary.
      if (gate.kind === 'tap') {
        console.error(`${gate.slot} BLOCKED: no isolated CI Docker daemon with preloaded images and child/build egress denied`);
        unsuccessful = true;
        continue;
      }
      try {
        const runtime = docker('runtime', containerArgs(config, 'slot', ['sh', '-ec', [
          'for tool in git bash openssl; do command -v "$tool" >/dev/null || { printf "missing %s\\n" "$tool"; exit 1; }; done',
          'node -v', 'npm -v',
        ].join('\n')]));
        if (runtime.trim() !== `${lock.node.version}\n${lock.node.npm}`) {
          throw new Error('pinned runtime does not match the Node/npm toolchain');
        }
      } catch (error) {
        console.error(`${gate.slot} BLOCKED: ${error instanceof Error ? error.message : String(error)}`);
        unsuccessful = true;
        continue;
      }
      try {
        const tap = docker(gate.slot, guestSlotArgs(config, gate.script));
        requireObservation(observeSuite(gate, tap), gate);
        console.log(`${gate.slot} PASS`);
      } catch (error) {
        console.error(`${gate.slot} FAIL: ${error instanceof Error ? error.message : String(error)}`);
        unsuccessful = true;
      }
    }
    if (unsuccessful) process.exitCode = 1;
  } catch (error) {
    for (const { slot } of roster) {
      console.error(`${slot} BLOCKED: preparation failed (${error instanceof Error ? error.message : String(error)})`);
    }
    process.exitCode = 1;
  } finally {
    run('sudo', ['-n', 'rm', '-rf', '--', work]);
  }
}

if (import.meta.main) {
  try {
    const [trusted, candidate, head] = process.argv.slice(2);
    if (!trusted || !candidate || !head) throw new Error('Expected protected checkout, candidate checkout and candidate SHA');
    main(trusted, candidate, head);
  } catch (error) {
    console.error(`guest-like: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
