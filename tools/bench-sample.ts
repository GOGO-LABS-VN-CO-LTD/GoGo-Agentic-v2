import { randomBytes } from 'node:crypto';
import { readFile, open, lstat } from 'node:fs/promises';
import { resolve, join, isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { canonicalDigest } from '../src/contracts/digests.ts';
import { deny, digest, id } from '../src/contracts/scope.ts';
import type { BenchmarkPorts } from '../src/planning/benchmark.ts';
import { capture, sampleRequests, scoreBenchmark } from '../src/planning/benchmark.ts';
import { readFreeze } from '../src/planning/benchmark-corpus.ts';
import { openRouterJudge } from '../src/reasoning/benchmark-judge.ts';
import type { JudgeAuthority } from '../src/reasoning/benchmark-judge.ts';

// Operator-owned composition connects the isolated DEV database, live export
// authority and G2 retry/outbox worker.
export interface DevBenchmark {
  authority: JudgeAuthority;
  readInvocation: BenchmarkPorts['readInvocation'];
  close(): Promise<void>;
}

const configSchema = z.strictObject({
  adapter: z.string().refine(isAbsolute), sampleCaseId: id, freeze: z.unknown(), core: z.unknown(),
  ownerPublicKey: z.string().min(1), custodianPublicKey: z.string().min(1),
  captures: z.array(z.strictObject({ baseline: capture, v2: capture })).length(3),
});
const review = z.object({ seed: digest, manifestDigest: digest });

async function writePrivate(path: string, data: unknown) {
  const file = await open(path, 'wx', 0o600);
  try {
    await file.writeFile(JSON.stringify(data, null, 2) + '\n');
    await file.sync();
  } finally {
    await file.close();
  }
}

async function main() {
  const [, , operation, configFile, receiptDirectory, ...rest] = process.argv;
  if (process.env.CI || process.env.GITHUB_ACTIONS || (operation !== '--dev-real' && operation !== '--prepare')
      || !configFile || !receiptDirectory || rest.length) return deny('benchmark_dev_opt_in_required');
  const root = resolve(receiptDirectory);
  const directory = await lstat(root);
  if (!directory.isDirectory() || (directory.mode & 0o077) !== 0 || directory.uid !== process.getuid?.()) {
    return deny('benchmark_private_receipt_directory_required');
  }

  const cfg = configSchema.parse(JSON.parse(await readFile(configFile, 'utf8')));
  const trust = { owner: cfg.ownerPublicKey, custodian: cfg.custodianPublicKey };
  const campaign = { freeze: cfg.freeze, core: cfg.core, trust };
  const manifest = readFreeze(cfg.freeze, trust);
  if (manifest.fixture || manifest.repeats !== 3 || !manifest.core.some(entry =>
    entry.caseId === cfg.sampleCaseId && entry.split === 'calibration')) return deny('benchmark_dev_sample_profile_required');
  const manifestDigest = canonicalDigest({ manifest, caseId: cfg.sampleCaseId, captures: cfg.captures });
  const approvalPath = join(root, 'judge-requests.json');
  const custodyPath = join(root, 'assignment-custody.json');
  if (operation === '--prepare') {
    const seed = randomBytes(32).toString('hex');
    const requests = sampleRequests(campaign, cfg.sampleCaseId, seed, cfg.captures);
    await writePrivate(custodyPath, { manifestDigest, seed });
    await writePrivate(approvalPath, { manifestDigest, requests });
    console.log(JSON.stringify({ requests: requests.length, openRouterCalls: 0 }));
    return;
  }

  const providerKey = process.env.OPENROUTER_API_KEY;
  if (!providerKey?.trim()) return deny('benchmark_openrouter_key_required');
  const approval = review.parse(JSON.parse(await readFile(custodyPath, 'utf8')));
  if (approval.manifestDigest !== manifestDigest) return deny('benchmark_prepared_sample_changed');
  sampleRequests(campaign, cfg.sampleCaseId, approval.seed, cfg.captures);

  // Each scoring attempt claims a fresh receipt directory, while the broker
  // accounts for all attempts in the same G3 window.
  await writePrivate(join(root, 'started.json'), { sampleCaseId: cfg.sampleCaseId, at: new Date().toISOString() });
  const adapter: unknown = await import(pathToFileURL(cfg.adapter).href);
  if (!adapter || typeof adapter !== 'object' || !('build' in adapter) || typeof adapter.build !== 'function') {
    return deny('benchmark_dev_adapter_required');
  }
  const build = adapter.build as () => Promise<DevBenchmark>;
  const dev = await build();
  const signal = AbortSignal.timeout(180_000);
  try {
    const result = await scoreBenchmark({ ...campaign, sampleCaseId: cfg.sampleCaseId, sampleSeed: approval.seed }, {
      capture: (arm, _packet, repeat) => Promise.resolve(cfg.captures[repeat]![arm]),
      readInvocation: invocation => dev.readInvocation(invocation),
      queueAndNotify: (pairId, reason) => dev.authority.queueAndNotify(pairId, reason, signal),
      judge: openRouterJudge(dev.authority, manifest, providerKey, signal),
      save: data => writePrivate(join(root, 'score-receipt.json'), data),
    });
    await writePrivate(join(root, 'owner-calibration.json'), result.ownerCalibration);
    console.log(JSON.stringify({ runId: result.runId, verdict: result.verdict, completedPairs: result.completedPairs,
      expectedPairs: result.expectedPairs, usage: result.usage }));
    if (result.verdict !== 'measured') process.exitCode = 1;
  } finally {
    await dev.close();
  }
}

if (import.meta.main ?? process.argv[1] === import.meta.filename) {
  try {
    await main();
  } catch {
    console.error('Benchmark sample stopped. Inspect the private DEV receipts and broker ledger.');
    process.exitCode = 1;
  }
}
