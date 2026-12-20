import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { z } from 'zod';
import { resultManifestSchema, type ResultManifest } from './trusted-admission/contract.ts';
import { hostGateName } from './trusted-admission/control.ts';
import { guestTimeout } from './trusted-admission/gate.ts';
import { numericId } from './trusted-admission/github.ts';

const executorWorkflow = 'trusted-admission-executor.yml';
const budgetMs = guestTimeout * 0.7;
const runList = z.array(z.object({ databaseId: numericId, attempt: numericId }));
type Proof = ResultManifest['proofs'][number];
type Timing = { elapsedMs: number; proof: Proof };
type SlotBudget = { samples: number; max?: Timing };

function gh(...args: string[]): string | undefined {
  const result = spawnSync('gh', args, {
    encoding: 'utf8', env: { ...process.env, GH_PROMPT_DISABLED: '1', GH_FORCE_TTY: '', NO_COLOR: '1' },
    timeout: 60_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  return result.status === 0 ? result.stdout : undefined;
}

function readReceipt(runId: number, attempt: number) {
  const directory = mkdtempSync(join(tmpdir(), 'ta-slot-budget-'));
  try {
    const downloaded = gh('run', 'download', String(runId), '--name', `admission-result-${attempt}`, '--dir', directory);
    if (downloaded === undefined) return undefined;
    const receipt = resultManifestSchema.parse(JSON.parse(readFileSync(join(directory, 'manifest.json'), 'utf8')));
    if (receipt.executor.runId !== runId || receipt.executor.attempt !== attempt ||
        receipt.proofs.some(proof => proof.runId !== runId || proof.attempt !== attempt ||
          !proof.executed || proof.exitCode !== 0 || proof.gateConclusion !== 'success') ||
        new Set(receipt.proofs.map(proof => proof.slot)).size !== receipt.proofs.length ||
        new Set(receipt.proofs.map(proof => proof.jobId)).size !== receipt.proofs.length) {
      throw new Error(`Executor receipt does not match run=${runId} attempt=${attempt}`);
    }
    return receipt;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function jobTiming(proof: Proof): number | undefined {
  const { runId, attempt, jobId, slot } = proof;
  const log = gh('run', 'view', String(runId), '--attempt', String(attempt), '--job', String(jobId), '--log');
  const prefix = `Admission / ${slot}\t${hostGateName}\t`;
  for (const line of log?.split(/\r?\n/) ?? []) {
    if (!line.startsWith(prefix)) continue;
    const match = /^\S+ Admission QEMU: outcome=success qemuElapsedMs=(\d+) exitStatus=0 signal=null$/.exec(line.slice(prefix.length));
    if (match) return Number(match[1]);
  }
  return undefined;
}

function main(args: string[]) {
  const [limit = '10'] = args;
  if (args.length > 1 || !/^[1-9]\d*$/.test(limit) || !Number.isSafeInteger(Number(limit))) {
    throw new Error('Usage: npm run ta:slot-budget -- [positive run count]');
  }
  const listing = gh('run', 'list', '--workflow', executorWorkflow, '--status', 'completed', '--limit', limit,
    '--json', 'databaseId,attempt');
  if (listing === undefined) throw new Error('Could not list trusted-admission executor runs using gh');
  const runs = runList.parse(JSON.parse(listing));
  const slots = new Map<string, SlotBudget>();
  for (const { databaseId: runId, attempt } of runs) {
    const receipt = readReceipt(runId, attempt);
    if (!receipt) {
      console.warn(`run=${runId} attempt=${attempt} NO DATA (receipt unavailable)`);
      continue;
    }
    for (const proof of receipt.proofs) {
      const budget = slots.get(proof.slot) ?? { samples: 0 };
      slots.set(proof.slot, budget);
      const elapsedMs = jobTiming(proof);
      if (elapsedMs === undefined) {
        console.warn(`${proof.slot} run=${runId} attempt=${attempt} job=${proof.jobId} NO DATA (timing unavailable)`);
        continue;
      }
      budget.samples++;
      if (!budget.max || elapsedMs > budget.max.elapsedMs) budget.max = { elapsedMs, proof };
    }
  }

  console.log(`Executor runs=${runs.length} budget=${budgetMs} ms per slot (70% of ${guestTimeout} ms)`);
  for (const [slot, { samples, max }] of [...slots].sort(([a], [b]) => a.localeCompare(b))) {
    if (!max) {
      console.log(`${slot} samples=0 p-max=NO DATA`);
      continue;
    }
    const { elapsedMs, proof: { runId, attempt, jobId } } = max;
    console.log(`${slot} samples=${samples} p-max=${elapsedMs} ms run=${runId} attempt=${attempt} job=${jobId} overBudget=${elapsedMs > budgetMs ? 'yes' : 'no'}`);
  }
  if (slots.size === 0) console.log('NO DATA');
}

if (import.meta.main) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  }
}
