import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { isScalar, parseDocument, visit } from 'yaml';
import { z } from 'zod';
import { digest } from '../contract.ts';

// GOGO-82 PR 3: the input lock of the admission guest image and its consistency with the repository.
const hex = digest;
const fingerprint = z.string().regex(/^[0-9A-F]{40}$/);
const https = z.url({ protocol: /^https$/ });
const imageRef = z.string().regex(/^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$/);
const word = z.string().regex(/^[a-z0-9][a-z0-9.+-]*$/);
export const f05ModelsManifest = 'deploy/cognee/f05/models.json';
const f05Dockerfile = 'deploy/cognee/f05/Dockerfile';
const f05Compose = 'deploy/cognee/f05/compose.yml';
// The two images compose.yml names that run-oracle.sh builds locally and tags per run; every other image is a pin.
const f05LocalImages = new Set(['gogo-f05-gate:${F05_RUN_ID:?}', 'gogo-f05-collector:${F05_RUN_ID:?}']);

/** The upstream `docker compose version --short` of the locked plugin package. */
export function composeVersion(lock: { docker: { debs: { package: string; version: string }[] } }): string | undefined {
  const deb = lock.docker.debs.find(entry => entry.package === 'docker-compose-plugin');
  return deb ? /^(\d+\.\d+\.\d+)-/.exec(deb.version)?.[1] : undefined;
}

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
  // #580: the F-05 offline model cache, bound as one reviewed manifest, and the upstream licence texts and model
  // cards (pinned revision or commit) that ship with it in the image and in the build evidence.
  f05: z.strictObject({
    models: z.strictObject({
      manifest: z.literal(f05ModelsManifest), sha256: hex,
      files: z.number().int().positive(), bytes: z.number().int().positive(),
    }),
    notices: z.array(z.strictObject({
      name: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]*$/).max(80), url: https, sha256: hex,
    })).min(1),
  }),
  notes: z.record(z.string(), z.string()),
}).superRefine((lock, context) => {
  const issue = (message: string) => context.addIssue({ code: 'custom', message });
  if (lock.apt.uri !== `https://snapshot.ubuntu.com/ubuntu/${lock.apt.snapshot}`) issue('apt.uri must name apt.snapshot');
  const notices = lock.f05.notices.map(notice => notice.name);
  if (new Set(notices).size !== notices.length) issue('f05.notices has duplicate names');
  // `docker compose` comes only from the verified docker-ce package path; provision.sh checks this exact version.
  if (lock.docker.debs.filter(deb => deb.package === 'docker-compose-plugin').length !== 1) {
    issue('docker.debs must lock exactly one docker-compose-plugin');
  } else if (composeVersion(lock) === undefined) {
    issue('docker-compose-plugin version must start with <major>.<minor>.<patch>-');
  }
  const abi = lock.kernel.abi.replace(/-generic$/, '');
  if (!lock.kernel.version.startsWith(`${abi}.`)) issue('kernel.version must belong to kernel.abi');
  for (const name of lock.kernel.purge) {
    if (name.includes(lock.kernel.abi) || name.includes(`${abi}.`) || name.endsWith(`-${abi}`)) issue(`kernel.purge must not remove the pinned kernel: ${name}`);
  }
  if (new Set(lock.kernel.purge).size !== lock.kernel.purge.length) issue('kernel.purge has duplicates');
});
export type InputLock = z.infer<typeof lockSchema>;

export interface RepoPins {
  packageLockSha256: string; images: string[]; node: string; npm: string;
  f05Models: { sha256: string; files: number; bytes: number };
}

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

/**
 * #580: the base of every F-05 build stage. The offline guest builds both targets with no network, so a stage that
 * names no digest, a stage built FROM another stage, a flag, or a `# syntax=` frontend (resolved remotely by
 * BuildKit) is refused rather than skipped.
 */
export function dockerfileBases(text: string, file = f05Dockerfile): string[] {
  const lines = text.split('\n');
  const bases: string[] = [];
  for (const [index, line] of lines.entries()) {
    if (/^\s*#\s*syntax\s*=/i.test(line)) throw new Error(`${file}:${index + 1} names a remote Dockerfile frontend`);
    if (/\\\s*$/.test(line) && /^\s*FROM\b/i.test(line)) throw new Error(`${file}:${index + 1} continues a FROM line`);
    if (!/^\s*FROM\b/i.test(line)) continue;
    const match = /^FROM ([^\s]+)(?: AS [a-z][a-z0-9_-]*)?$/.exec(line.trimEnd());
    const ref = match?.[1];
    if (!ref || !imageRef.safeParse(ref).success) throw new Error(`${file}:${index + 1} is not FROM <repo>:<tag>@sha256:<digest>`);
    bases.push(ref);
  }
  if (bases.length === 0) throw new Error(`${file} has no FROM`);
  return bases;
}

// Only the service keys used by this stack. New hooks, providers, build inputs
// or image-backed mounts require an explicit decision about the guest lock.
const composeService = z.strictObject({
  image: z.string(),
  build: z.strictObject({ context: z.literal('.'), target: z.enum(['gate', 'collector']) }).optional(),
  volumes: z.array(z.string()).optional(),
  command: z.unknown().optional(), environment: z.unknown().optional(), depends_on: z.unknown().optional(),
  ports: z.unknown().optional(), networks: z.unknown().optional(), network_mode: z.unknown().optional(),
  restart: z.unknown().optional(), read_only: z.unknown().optional(), cap_drop: z.unknown().optional(),
  security_opt: z.unknown().optional(), cpus: z.unknown().optional(), mem_limit: z.unknown().optional(),
  memswap_limit: z.unknown().optional(), pids_limit: z.unknown().optional(),
}, { error: issue => issue.code === 'unrecognized_keys' ? issue.keys.join(', ') + ' is refused' : undefined });
const composeFile = z.strictObject({
  name: z.string().optional(), services: z.record(z.string(), composeService),
  networks: z.record(z.string(), z.unknown()).optional(), volumes: z.record(z.string(), z.unknown()).optional(),
});

/**
 * #580: the image of every F-05 Compose service, read from the parsed YAML (any key quoting or flow style), is a digest
 * pin or one of the two images run-oracle.sh builds locally. Anchors, aliases, merge keys and explicit tags (Compose
 * resolves `<<`, `!reset`, `!override`) are refused, so the parsed services are exactly the ones Compose runs.
 */
export function composeImages(text: string, file = f05Compose): string[] {
  const document = parseDocument(text, { uniqueKeys: true, merge: false });
  const [problem] = [...document.errors, ...document.warnings];
  if (problem) throw new Error(`${file} is not plain YAML: ${problem.message.split('\n')[0] ?? ''}`);
  visit(document, {
    Alias: () => { throw new Error(`${file} uses a YAML alias`); },
    Node: (_key, node) => { if (node.anchor || node.tag) throw new Error(`${file} uses a YAML anchor or tag`); },
    Pair: (_key, pair) => { if (!isScalar(pair.key) || pair.key.value === '<<') throw new Error(`${file} uses a YAML merge key or a complex key`); },
  });
  const parsed = composeFile.safeParse(document.toJS());
  if (!parsed.success) throw new Error(`${file} is not the F-05 Compose shape: ${parsed.error.issues.map(issue => `${issue.path.join('.')} ${issue.message}`).join('; ')}`);
  const images: string[] = [];
  for (const [name, service] of Object.entries(parsed.data.services)) {
    const local = f05LocalImages.has(service.image);
    if (!local && service.build !== undefined) throw new Error(`${file} services.${name} builds an image that is not built locally`);
    if (local && service.build === undefined) throw new Error(`${file} services.${name} names a local image without building it`);
    if (local) continue;
    if (!imageRef.safeParse(service.image).success) throw new Error(`${file} services.${name}.image is not a digest pin`);
    images.push(service.image);
  }
  return images;
}

const modelsSchema = z.object({
  version: z.literal(1),
  repos: z.array(z.object({
    repo: z.string().min(1), revision: z.string().regex(/^[0-9a-f]{40}$/),
    files: z.array(z.object({ path: z.string().min(1), size: z.number().int().positive(), sha256: hex })).min(1),
  })).min(1),
});

function f05Models(root: string): RepoPins['f05Models'] {
  const raw = readFileSync(join(root, f05ModelsManifest));
  const files = modelsSchema.parse(JSON.parse(raw.toString('utf8'))).repos.flatMap(repo => repo.files);
  return { sha256: sha256(raw), files: files.length, bytes: files.reduce((total, file) => total + file.size, 0) };
}

/** The image, Node, lockfile and model pins the guest must carry, read from one repository tree. */
export function readRepoPins(root: string): RepoPins {
  const engines = z.object({ engines: z.strictObject({ node: z.string(), npm: z.string() }) })
    .parse(JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))).engines;
  const images = [
    ...constants.map(([file, name]) => constant(root, file, name)),
    ...dockerfileBases(readFileSync(join(root, f05Dockerfile), 'utf8')),
    ...composeImages(readFileSync(join(root, f05Compose), 'utf8')),
  ];
  return {
    packageLockSha256: sha256(readFileSync(join(root, 'package-lock.json'))),
    // The F-05 stack reuses the pgvector pin; one guest image serves every reference to it.
    images: [...new Set(images)],
    node: `v${engines.node}`,
    npm: engines.npm,
    f05Models: f05Models(root),
  };
}

/** Image digests, Node/npm versions and the model manifest in the lock must equal the repository pins. */
export function lockFindings(lock: InputLock, repo: RepoPins): string[] {
  const findings: string[] = [];
  const models = lock.f05.models;
  if (models.sha256 !== repo.f05Models.sha256) {
    findings.push(`Locked ${f05ModelsManifest} sha256 ${models.sha256} differs from the tree ${repo.f05Models.sha256}`);
  }
  if (models.files !== repo.f05Models.files || models.bytes !== repo.f05Models.bytes) {
    findings.push(`Locked model cache ${models.files} files/${models.bytes} bytes differs from the manifest ` +
      `${repo.f05Models.files} files/${repo.f05Models.bytes} bytes`);
  }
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
