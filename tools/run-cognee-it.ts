// #576 B1 F-05: the one entry point of the integration-cognee slot (npm run test:cognee:it) on all three lanes.
// It only chooses paths and then runs `run-oracle.sh run`; it never pulls images or fetches models (#580 offline
// contract). Ruling: dev/handoffs/agentic-v2/night/brainb1-cognee-wiring.md.
//   Hosted CI: the workflow's prep step ran `pull` and `fetch-models` and exported F05_HOSTED_MODELS_DIR under
//              RUNNER_TEMP; scratch is a fresh directory under RUNNER_TEMP.
//   TA guest and guest-like VM: the supervisor's `env -i` as admission (UID 1000, rootless socket, no route out);
//              the models are the root-owned, read-only cache the protected image installed at
//              /opt/gogo/f05/models/<sha256 of the candidate models.json>; scratch is under /home/admission.
// Any other combination of environment fails before the oracle runs. stdout, stderr and the exit status are the
// oracle's own, so the TAP stream stays the only stdout and the slot gate reads it unchanged.
import { spawnSync } from 'node:child_process';
import { accessSync, constants, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { externalRoutes } from './trusted-admission/guest-image/f05-smoke.ts';
import { f05ModelsManifest, readLock, sha256 } from './trusted-admission/guest-image/lock.ts';

export const guestHome = '/home/admission';
export const guestRuntime = '/run/user/1000';
export const guestDockerHost = `unix://${guestRuntime}/docker.sock`;
const stampFile = 'f05-models.sha256';
const hostedKeys = ['GITHUB_ACTIONS', 'RUNNER_TEMP', 'F05_HOSTED_MODELS_DIR'] as const;

export type CogneeEnv = Readonly<Record<string, string | undefined>>;
/** What the wrapper reads from the machine. Tests replace it; the real one is `systemHost`. */
export type CogneeHost = {
  uid: () => number;
  ownerUid: (path: string) => number;
  isSocket: (path: string) => boolean;
  writable: (path: string) => boolean;
  routeFiles: { ipv4: string; ipv6: string };
  guestModelsRoot: string;
  /** Parent of the guest scratch directory: /home/admission in the guest. */
  guestScratchParent: string;
  /** Runs `bash <args>` with the given environment, inheriting stdio; returns the exit status. */
  oracle: (args: string[], env: NodeJS.ProcessEnv, cwd: string) => number;
};
export type CogneePlan = { mode: 'hosted' | 'guest'; modelsDir: string; scratchParent: string };

export const systemHost: CogneeHost = {
  uid: () => process.getuid?.() ?? -1,
  ownerUid: path => lstatSync(path).uid,
  isSocket: path => { try { return lstatSync(path).isSocket(); } catch { return false; } },
  writable: path => { try { accessSync(path, constants.W_OK); return true; } catch { return false; } },
  routeFiles: { ipv4: '/proc/net/route', ipv6: '/proc/net/ipv6_route' },
  guestModelsRoot: '/opt/gogo/f05/models',
  guestScratchParent: guestHome,
  oracle: (args, env, cwd) => {
    const result = spawnSync('bash', args, { cwd, env, stdio: 'inherit' });
    if (result.error) throw result.error;
    return result.status ?? 1;
  },
};

const refuse = (message: string): never => { throw new Error(`F05 cognee-it: ${message}`); };
const inside = (path: string, parent: string) => path === parent || path.startsWith(parent + '/');

function directory(path: string, label: string): string {
  if (!isAbsolute(path)) refuse(`${label} must be an absolute path`);
  if (!existsSync(path) || !statSync(path).isDirectory()) refuse(`${label} ${path} is not a directory`);
  return realpathSync(path);
}

/** The cache must carry the stamp of the candidate's manifest; the oracle re-verifies every byte before the run. */
function requireStamp(modelsDir: string, manifestSha: string) {
  const stamp = join(modelsDir, stampFile);
  if (!existsSync(stamp) || readFileSync(stamp, 'ascii') !== manifestSha) refuse(`model cache ${modelsDir} is not stamped ${manifestSha}`);
}

export function planCogneeRun(root: string, env: CogneeEnv, host: CogneeHost): CogneePlan {
  const checkout = realpathSync(root);
  const manifestSha = sha256(readFileSync(join(checkout, f05ModelsManifest)));
  const locked = readLock(join(checkout, 'tools/trusted-admission/guest-image/inputs.lock.json')).f05.models.sha256;
  if (manifestSha !== locked) refuse(`${f05ModelsManifest} sha256 ${manifestSha} is not the locked ${locked}`);
  if (env.TESTCONTAINERS_RYUK_DISABLED !== 'true') refuse('TESTCONTAINERS_RYUK_DISABLED=true is required');
  const hosted = hostedKeys.filter(key => env[key] !== undefined);

  if (hosted.length === hostedKeys.length) {
    if (env.GITHUB_ACTIONS !== 'true') refuse('GITHUB_ACTIONS must be true on hosted CI');
    // Review F-02: hosted mode never applies inside the admission guest, which must pass the guest checks below.
    if (env.HOME === guestHome || env.DOCKER_HOST === guestDockerHost || env.V2_DOCKER_HOST === guestDockerHost) {
      refuse('hosted CI keys in the admission guest environment');
    }
    const temp = directory(env.RUNNER_TEMP ?? '', 'RUNNER_TEMP');
    const modelsDir = directory(env.F05_HOSTED_MODELS_DIR ?? '', 'F05_HOSTED_MODELS_DIR');
    if (inside(temp, checkout) || !inside(modelsDir, temp) || modelsDir === temp) {
      refuse('F05_HOSTED_MODELS_DIR must lie under RUNNER_TEMP, outside the checkout');
    }
    requireStamp(modelsDir, manifestSha);
    return { mode: 'hosted', modelsDir, scratchParent: temp };
  }
  if (hosted.length !== 0) refuse(`hosted CI needs all of ${hostedKeys.join(', ')}; got only ${hosted.join(', ')}`);

  // The TA guest and the guest-like VM: the supervisor's admission environment, nothing else.
  if (env.HOME !== guestHome || env.XDG_RUNTIME_DIR !== guestRuntime ||
      env.DOCKER_HOST !== guestDockerHost || env.V2_DOCKER_HOST !== guestDockerHost) {
    refuse('not the admission guest environment (HOME, XDG_RUNTIME_DIR, DOCKER_HOST, V2_DOCKER_HOST)');
  }
  if (host.uid() !== 1000) refuse('the guest slot runs as admission (uid 1000)');
  if (!host.isSocket(guestDockerHost.slice('unix://'.length))) refuse(`${guestDockerHost} is not the rootless Docker socket`);
  const ipv6 = existsSync(host.routeFiles.ipv6) ? readFileSync(host.routeFiles.ipv6, 'utf8') : '';
  const routes = externalRoutes(readFileSync(host.routeFiles.ipv4, 'utf8'), ipv6);
  if (routes.length) refuse(`the guest has routes outside loopback: ${routes.join(', ')}`);
  const modelsDir = directory(join(host.guestModelsRoot, manifestSha), 'guest model cache');
  if (host.ownerUid(modelsDir) !== 0 || host.writable(modelsDir)) refuse(`model cache ${modelsDir} must be root-owned and read-only`);
  requireStamp(modelsDir, manifestSha);
  const scratchParent = directory(host.guestScratchParent, 'guest scratch parent');
  if (inside(scratchParent, checkout)) refuse('guest scratch must lie outside the checkout');
  return { mode: 'guest', modelsDir, scratchParent };
}

/** Plans, creates scratch with `build` and `run`, runs the oracle once, removes scratch; returns the oracle's status. */
export function runCogneeIt(root: string, env: CogneeEnv, host: CogneeHost): number {
  let plan: CogneePlan;
  try {
    plan = planCogneeRun(root, env, host);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    return 1;
  }
  const checkout = realpathSync(root);
  const scratch = mkdtempSync(join(plan.scratchParent, 'f05-it-'));
  try {
    const build = join(scratch, 'build');
    const run = join(scratch, 'run');
    mkdirSync(build);
    mkdirSync(run);
    console.error(`F05 cognee-it: ${plan.mode} models=${plan.modelsDir} scratch=${scratch}`);
    return host.oracle([join(checkout, 'deploy/cognee/f05/run-oracle.sh'), 'run', build, plan.modelsDir],
      { ...env, F05_RUN_ROOT: run, TESTCONTAINERS_RYUK_DISABLED: 'true' }, checkout);
  } finally {
    // After the oracle's own checked teardown; collector-owned files may stay in a throwaway guest overlay.
    try { rmSync(scratch, { recursive: true, force: true }); } catch { console.error(`F05 cognee-it: scratch ${scratch} not fully removed`); }
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = runCogneeIt(resolve(import.meta.dirname, '..'), process.env, systemHost);
}
