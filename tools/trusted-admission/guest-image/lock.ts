import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { z } from 'zod';
import { digest } from '../contract.ts';

// GOGO-82 PR 3: the input lock of the admission guest image and its consistency with the repository.
const hex = digest;
const fingerprint = z.string().regex(/^[0-9A-F]{40}$/);
const https = z.url({ protocol: /^https$/ });
const imageRef = z.string().regex(/^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$/);
const word = z.string().regex(/^[a-z0-9][a-z0-9.+-]*$/);

export const lockSchema = z.strictObject({
  schemaVersion: z.literal(1),
  ubuntu: z.strictObject({
    release: z.string().regex(/^noble\/release-\d{8}$/), url: https, sha256: hex, bytes: z.number().int().positive(),
    sha256sumsUrl: https, sha256sumsSha256: hex, signatureUrl: https, signerFingerprint: fingerprint,
    keyring: z.strictObject({ path: z.string().startsWith('/usr/share/keyrings/'), package: z.string().min(1), sha256: hex }),
  }),
  node: z.strictObject({
    version: z.string().regex(/^v\d+\.\d+\.\d+$/), npm: z.string().regex(/^\d+\.\d+\.\d+$/), url: https, sha256: hex,
    shasumsUrl: https, shasumsSha256: hex, signatureUrl: https, signerFingerprints: z.array(fingerprint).min(1),
    releaseKeys: z.strictObject({ repository: https, commit: z.string().regex(/^[0-9a-f]{40}$/), url: https, sha256: hex }),
  }),
  apt: z.strictObject({
    snapshot: z.string().regex(/^\d{8}T\d{6}Z$/), uri: https, suites: z.array(word).min(1),
    components: z.array(word).min(1), packages: z.array(word).min(1), remove: z.array(word),
  }),
  // The cloud image boots the kernel of its release; the guest boots this pinned kernel instead (A6 CVE gate).
  // provision.sh installs exactly `linux-image-<abi>=<version>` and `linux-modules-<abi>=<version>` from the snapshot,
  // purges exactly `purge` (the replaced kernel family) and checks that only the pinned kernel can boot.
  kernel: z.strictObject({
    abi: z.string().regex(/^\d+\.\d+\.\d+-\d+-generic$/),
    version: z.string().regex(/^\d+\.\d+\.\d+-\d+\.\d+$/),
    // Snapshot Packages sha256 of the two pinned .debs; provision.sh compares apt-cache show before installing.
    imageSha256: hex, modulesSha256: hex,
    purge: z.array(z.string().regex(/^linux-[a-z0-9][a-z0-9.+-]*$/)).min(1),
  }),
  docker: z.strictObject({
    branch: z.literal('docker-ce'), repository: https, suite: word, component: word, keyUrl: https, keySha256: hex,
    keyFingerprint: fingerprint,
    debs: z.array(z.strictObject({
      package: word, version: z.string().regex(/^[0-9A-Za-z.+:~-]+$/),
      filename: z.string().regex(/^dists\/[a-z]+\/pool\/[a-z]+\/amd64\/[A-Za-z0-9.+~_-]+\.deb$/), sha256: hex,
    })).min(1),
  }),
  images: z.array(z.strictObject({ ref: imageRef, source: z.string().min(1), amd64: z.string().regex(/^sha256:[0-9a-f]{64}$/) })).min(1),
  npmRegistry: z.literal('https://registry.npmjs.org/'),
  npmLocks: z.array(hex).min(1),
  tools: z.strictObject({
    syft: z.strictObject({ version: z.string().regex(/^\d+\.\d+\.\d+$/), url: https, sha256: hex }),
    grype: z.strictObject({ version: z.string().regex(/^\d+\.\d+\.\d+$/), url: https, sha256: hex }),
  }),
  notes: z.record(z.string(), z.string()),
}).superRefine((lock, context) => {
  const issue = (message: string) => context.addIssue({ code: 'custom', message });
  if (lock.apt.uri !== `https://snapshot.ubuntu.com/ubuntu/${lock.apt.snapshot}`) issue('apt.uri must name apt.snapshot');
  const abi = lock.kernel.abi.replace(/-generic$/, '');
  if (!lock.kernel.version.startsWith(`${abi}.`)) issue('kernel.version must belong to kernel.abi');
  for (const name of lock.kernel.purge) {
    if (name.includes(lock.kernel.abi) || name.includes(`${abi}.`) || name.endsWith(`-${abi}`)) issue(`kernel.purge must not remove the pinned kernel: ${name}`);
  }
  if (new Set(lock.kernel.purge).size !== lock.kernel.purge.length) issue('kernel.purge has duplicates');
});
export type InputLock = z.infer<typeof lockSchema>;

export interface RepoPins { packageLockSha256: string; images: string[]; node: string; npm: string }

const constants = [
  ['src/launcher/pins.ts', 'NODE_BASE'],
  ['test/integration/pg-fixture.ts', 'PGVECTOR_IMAGE'],
  ['src/temporal/topology.ts', 'TEMPORAL_SERVER_IMAGE'],
  ['src/temporal/topology.ts', 'TEMPORAL_SCHEMA_IMAGE'],
] as const;

export const sha256 = (bytes: Buffer | string) => createHash('sha256').update(bytes).digest('hex');

function constant(root: string, file: string, name: string): string {
  const matches = [...readFileSync(join(root, file), 'utf8').matchAll(new RegExp(`^export const ${name} = '([^']+)';$`, 'gm'))];
  if (matches.length !== 1 || !matches[0]?.[1]) throw new Error(`Expected exactly one ${name} in ${file}`);
  return imageRef.parse(matches[0][1]);
}

/** The image, Node and lockfile pins the guest must carry, read from one repository tree. */
export function readRepoPins(root: string): RepoPins {
  const engines = z.object({ engines: z.strictObject({ node: z.string(), npm: z.string() }) })
    .parse(JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))).engines;
  return {
    packageLockSha256: sha256(readFileSync(join(root, 'package-lock.json'))),
    images: constants.map(([file, name]) => constant(root, file, name)),
    node: `v${engines.node}`,
    npm: engines.npm,
  };
}

/** Image digests and Node/npm versions in the lock must equal the repository constants. */
export function lockFindings(lock: InputLock, repo: RepoPins): string[] {
  const findings: string[] = [];
  const locked = lock.images.map(image => image.ref);
  for (const ref of repo.images) if (!locked.includes(ref)) findings.push(`Image ${ref} is not in the guest image lock`);
  for (const ref of locked) if (!repo.images.includes(ref)) findings.push(`Locked image ${ref} is not a repository pin`);
  if (new Set(locked).size !== locked.length) findings.push('Duplicate image in the guest image lock');
  if (lock.node.version !== repo.node) findings.push(`Locked Node ${lock.node.version} differs from engines ${repo.node}`);
  if (lock.node.npm !== repo.npm) findings.push(`Locked npm ${lock.node.npm} differs from engines ${repo.npm}`);
  return findings;
}

/** T3: once an image is pinned, its lock must cover this tree's package-lock.json, images and Node. */
export function guestImageFindings(pin: unknown, lock: InputLock, repo: RepoPins): string[] {
  if (pin === null) return [];
  return [
    ...lockFindings(lock, repo),
    ...(lock.npmLocks.includes(repo.packageLockSha256) ? [] : [
      `package-lock.json sha256 ${repo.packageLockSha256} is not in the pinned image's npm cache`,
    ]),
  ];
}

/** Lockfiles whose packages resolve outside the npm registry cannot be cached for the offline guest. */
export function registryFindings(lockfile: string, registry: InputLock['npmRegistry']): string[] {
  const parsed = z.object({ lockfileVersion: z.literal(3), packages: z.record(z.string(), z.object({
    resolved: z.string().optional(), integrity: z.string().optional(), link: z.boolean().optional(), inBundle: z.boolean().optional(),
  })) }).safeParse(JSON.parse(lockfile));
  if (!parsed.success) return ['Lockfile is not an npm v3 lockfile'];
  const findings: string[] = [];
  for (const [path, entry] of Object.entries(parsed.data.packages)) {
    if (path === '') continue;
    // Workspace or out-of-tree keys would let npm read a local path instead of a registry tarball.
    if (!path.startsWith('node_modules/') || path.includes('\\') || path.includes('\0') ||
        path.split('/').some(part => part === '' || part === '.' || part === '..')) {
      findings.push(`${path} is not under node_modules/`);
      continue;
    }
    if (entry.inBundle && !entry.resolved) continue;
    if (entry.link) findings.push(`${path} is a linked package`);
    else if (!entry.resolved?.startsWith(registry)) findings.push(`${path} resolves outside ${registry}`);
    else if (!entry.integrity?.startsWith('sha512-')) findings.push(`${path} has no sha512 integrity`);
  }
  return findings;
}

export function readLock(path: string): InputLock {
  return lockSchema.parse(JSON.parse(readFileSync(path, 'utf8')));
}

/**
 * Build-time check: the committed lock matches the checked-out tree, every cached lockfile resolves only to
 * the registry, and the resolved lock records the lockfiles this build actually caches.
 */
export function prepare(root: string, lockPath: string, lockDirs: string[]) {
  const lock = readLock(lockPath);
  const findings = lockFindings(lock, readRepoPins(root));
  const npmLocks: string[] = [];
  for (const dir of lockDirs) {
    const text = readFileSync(join(dir, 'package-lock.json'), 'utf8');
    z.object({}).loose().parse(JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')));
    findings.push(...registryFindings(text, lock.npmRegistry).map(finding => `${dir}: ${finding}`));
    npmLocks.push(sha256(text));
  }
  return { findings, resolved: { ...lock, npmLocks: [...new Set(npmLocks)].sort() } };
}

if (import.meta.main) {
  try {
    const [command, root, lockPath, out, ...dirs] = process.argv.slice(2);
    if (command !== 'prepare' || !root || !lockPath || !out || dirs.length === 0) {
      throw new Error('Usage: lock.ts prepare <repo-root> <inputs.lock.json> <resolved-out.json> <lock-dir>...');
    }
    const { findings, resolved } = prepare(resolve(root), resolve(lockPath), dirs.map(dir => resolve(dir)));
    if (findings.length) throw new Error(findings.join('; '));
    writeFileSync(resolve(out), `${JSON.stringify(resolved, null, 2)}\n`);
    console.log(JSON.stringify({ npmLocks: resolved.npmLocks }));
  } catch (error) {
    console.error('Guest image lock error:', error instanceof Error ? error.message.slice(0, 4000) : 'unknown');
    process.exitCode = 1;
  }
}
