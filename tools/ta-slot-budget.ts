import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { z } from 'zod';
import { resultManifestSchema, type ResultManifest } from './trusted-admission/contract.ts';
import { gateJob, hostGateName, jobRecordSchema, suiteSlot } from './trusted-admission/control.ts';
import { guestTimeout } from './trusted-admission/gate.ts';
import { jobSchema, numericId } from './trusted-admission/github.ts';

const executorWorkflow = 'trusted-admission-executor.yml';
const budgetMs = guestTimeout * 0.7;
const runList = z.array(z.object({ databaseId: numericId, attempt: numericId }));
const jobPages = z.array(z.object({ jobs: z.array(jobSchema) }));
type SlotJob = Pick<ResultManifest['proofs'][number], 'slot' | 'runId' | 'attempt' | 'jobId'>;
type Timing = { elapsedMs: number; job: SlotJob };
type SlotBudget = { samples: number; max?: Timing };

function gh(...args: string[]): string | undefined {
  const result = spawnSync('gh', args, {
    encoding: 'utf8', env: { ...process.env, GH_PROMPT_DISABLED: '1', GH_FORCE_TTY: '', NO_COLOR: '1' },
    timeout: 60_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  return result.status === 0 ? result.stdout : undefined;
}

function downloadManifest(runId: number, name: string): unknown {
  const directory = mkdtempSync(join(tmpdir(), 'ta-slot-budget-'));
  try {
    const downloaded = gh('run', 'download', String(runId), '--name', name, '--dir', directory);
    if (downloaded === undefined) return undefined;
    return JSON.parse(readFileSync(join(directory, 'manifest.json'), 'utf8'));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function readReceipt(runId: number, attempt: number) {
  const manifest = downloadManifest(runId, `admission-result-${attempt}`);
  if (manifest === undefined) return undefined;
  const receipt = resultManifestSchema.parse(manifest);
  if (receipt.executor.runId !== runId || receipt.executor.attempt !== attempt ||
      receipt.proofs.some(proof => proof.runId !== runId || proof.attempt !== attempt ||
        !proof.executed || proof.exitCode !== 0 || proof.gateConclusion !== 'success') ||
      new Set(receipt.proofs.map(proof => proof.slot)).size !== receipt.proofs.length ||
      new Set(receipt.proofs.map(proof => proof.jobId)).size !== receipt.proofs.length) {
    throw new Error(`Executor receipt does not match run=${runId} attempt=${attempt}`);
  }
  return receipt;
}

function readSlotJobs(runId: number, attempt: number): SlotJob[] {
  // Collect is skipped when a sibling slot fails, even if this job uploaded its receipt.
  const listing = gh('api', `repos/{owner}/{repo}/actions/runs/${runId}/attempts/${attempt}/jobs?per_page=100`,
    '--paginate', '--slurp');
  if (listing === undefined) return [];
  const jobs = jobPages.parse(JSON.parse(listing)).flatMap(page => page.jobs);
  const slots: SlotJob[] = [];
  for (const job of jobs) {
    const slot = suiteSlot.exec(job.name ?? '')?.[1];
    if (!slot || slot === 'none' || job.run_id !== runId ||
        (job.run_attempt !== undefined && job.run_attempt !== attempt) ||
        job.status !== 'completed' || job.conclusion !== 'success') continue;
    try {
      gateJob(jobs, job, slot);
    } catch {
      continue;
    }
    const manifest = downloadManifest(runId, `admission-job-${attempt}-${slot}`);
    if (manifest === undefined) continue;
    const receipt = jobRecordSchema.parse(manifest);
    if (receipt.executor.runId !== runId || receipt.executor.attempt !== attempt || receipt.slot !== slot ||
        !job.check_run_url.endsWith(`/check-runs/${receipt.checkRunId}`) ||
        receipt.measuredSha === null || receipt.observation === null) {
      throw new Error(`Slot receipt does not match ${slot} run=${runId} attempt=${attempt} job=${job.id}`);
    }
    slots.push({ slot, runId, attempt, jobId: job.id });
  }
  return slots;
}

function jobTiming({ runId, attempt, jobId, slot }: SlotJob): number | undefined {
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
    const jobs = receipt?.proofs ?? readSlotJobs(runId, attempt);
    if (!receipt && jobs.length === 0) {
      console.warn(`run=${runId} attempt=${attempt} NO DATA (receipt unavailable)`);
    }
    for (const job of jobs) {
      const budget = slots.get(job.slot) ?? { samples: 0 };
      slots.set(job.slot, budget);
      const elapsedMs = jobTiming(job);
      if (elapsedMs === undefined) {
        console.warn(`${job.slot} run=${runId} attempt=${attempt} job=${job.jobId} NO DATA (timing unavailable)`);
        continue;
      }
      budget.samples++;
      if (!budget.max || elapsedMs > budget.max.elapsedMs) budget.max = { elapsedMs, job };
    }
  }

  console.log(`Executor runs=${runs.length} budget=${budgetMs} ms per slot (70% of ${guestTimeout} ms)`);
  for (const [slot, { samples, max }] of [...slots].sort(([a], [b]) => a.localeCompare(b))) {
    if (!max) {
      console.log(`${slot} samples=0 p-max=NO DATA`);
      continue;
    }
    const { elapsedMs, job: { runId, attempt, jobId } } = max;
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
