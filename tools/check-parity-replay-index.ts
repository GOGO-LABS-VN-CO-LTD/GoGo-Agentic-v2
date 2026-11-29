import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import { nonblank, readJson, repoRoot, runCheck, sha } from './inputs.ts';

const owner = 'V1/#90/01';
const handoff = 'V1/docs/MENTION-HANDOFF-WORKFLOW.md/01';
const requiredRows = [owner, handoff] as const;
const ownerCase = '#12/1.02 and #12/1.01 reject A and admit B once after fresh Owner review';
const lifecycle = 'Temporal 1.32.2 and PostgreSQL durable Goal lifecycle';
const runRef = z.string().regex(/^https:\/\/github\.com\/GOGO-LABS-VN-CO-LTD\/GoGo-Agentic-v2\/actions\/runs\/\d+(?:\/job\/\d+)?$/i);
const decisionRef = z.string().regex(
  /^https:\/\/(?:github\.com\/[\w.-]+\/[\w.-]+\/(?:issues|pull)\/\d+#issuecomment-\d+|t\.me\/(?:c\/\d+|[\w]+)\/\d+)$/,
);
const decisionDate = z.iso.date();

const inventorySchema = z.object({
  rows: z.array(z.object({ id: nonblank, verification_vector: nonblank })),
});
const artifactSchema = z.strictObject({
  replays: z.array(z.strictObject({
    row: nonblank,
    case: z.string().optional(),
    tested_sha: z.string().optional(),
    run_ref: z.string().optional(),
    tap: z.string().optional(),
  })).default([]),
  waivers: z.array(z.strictObject({
    row: nonblank,
    decision: z.string().optional(),
    owner: z.string().optional(),
    decision_ref: z.string().optional(),
    decided_on: z.string().optional(),
  })).default([]),
});
type Artifact = z.infer<typeof artifactSchema>;

function readArtifact(path: string | undefined): Artifact {
  if (path) {
    try {
      return readJson(path, artifactSchema);
    } catch (error) {
      if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) throw error;
    }
  }
  return artifactSchema.parse({});
}

function passedLifecycleCase(tap: string): boolean {
  const lines = tap.split(/\r?\n/);
  const start = lines.indexOf(`# Subtest: ${lifecycle}`);
  if (start < 0) return false;
  const end = lines.findIndex((line, index) => index > start && /^(?:not )?ok \d+ - /.test(line));
  if (end < 0 || lines[end]?.replace(/^(?:not )?ok \d+ - /, '') !== lifecycle) return false;
  const caseName = ownerCase.replaceAll('#', '\\#');
  const results = lines.slice(start + 1, end).filter(line => {
    const match = /^    (?:not )?ok \d+ - (.*)$/.exec(line);
    return match?.[1] === caseName || match?.[1]?.startsWith(`${caseName} # `);
  });
  return results.length === 1 && results[0]?.replace(/^    ok \d+ - /, '') === caseName;
}

function replayProblem(replay: Artifact['replays'][number], revision: string): string | undefined {
  if (!sha.safeParse(replay.tested_sha).success) return 'replay is missing a full tested SHA';
  if (replay.tested_sha !== revision) {
    return `tested SHA ${replay.tested_sha} does not match expected revision ${revision}`;
  }
  if (replay.case !== ownerCase) return 'replay case does not match the Owner case from #189';
  if (!runRef.safeParse(replay.run_ref).success) return 'replay is missing a CI run reference';
  if (!replay.tap || !passedLifecycleCase(replay.tap)) return 'missing passing PG/Temporal TAP result for the Owner case';
}

function waiverProblem(waiver: Artifact['waivers'][number]): string | undefined {
  if (!waiver.decided_on) return 'Owner waiver is missing a decision date';
  if (!decisionDate.safeParse(waiver.decided_on).success) return 'Owner waiver has an invalid decision date';
  if (waiver.decision !== 'waive' || !nonblank.safeParse(waiver.owner).success ||
      !decisionRef.safeParse(waiver.decision_ref).success) {
    return 'waiver is missing a traceable Owner decision';
  }
}

runCheck(() => {
  const { values } = parseArgs({ options: {
    revision: { type: 'string' }, artifact: { type: 'string' }, help: { type: 'boolean' },
  } });
  if (values.help) {
    console.log(`Usage: node --import tsx tools/check-parity-replay-index.ts --revision FULL_SHA [--artifact FILE]
FILE is a local JSON export. It accepts two optional arrays:
  replays: {row, case, tested_sha, run_ref, tap}
  waivers: {row, decision: "waive", owner, decision_ref, decided_on: "YYYY-MM-DD"}
Export the tested checkout SHA and Node TAP from the same PG/Temporal CI run.
Export the Owner identity and date from the row-specific decision comment or message.
The checker reads the supplied export offline. It does not fetch or authenticate its sources.
Exit 1 if any required row has a GAP.`);
    return;
  }
  const revision = sha.parse(values.revision);
  const inventory = readJson(join(repoRoot(), 'docs/parity/v1-parity-inventory.json'), inventorySchema);
  const artifact = readArtifact(values.artifact);

  const rows = requiredRows.map(id => {
    const row = inventory.rows.find(item => item.id === id);
    const reasons: string[] = [];
    if (!row) reasons.push('required row is missing from the V1 parity inventory');
    const replays = artifact.replays.filter(replay => replay.row === id);
    const [replay] = replays;
    let evidence = null;
    const waivers = artifact.waivers.filter(waiver => waiver.row === id);
    const [candidate] = waivers;
    let waiver = null;

    if (id === handoff) {
      reasons.push('missing replay for sender/recipient identity, wrong role denial and accepted handoff receipt');
    } else {
      const problem = replays.length > 1 ? 'multiple replay receipts for the required row'
        : replay ? replayProblem(replay, revision) : 'missing replay artifact';
      if (problem) reasons.push(problem);
      else if (replay && row) {
        evidence = {
          source: '#189',
          case: ownerCase,
          tested_sha: revision,
          run_ref: replay.run_ref,
          covers: 'Owner rejects A, successor B is applied, and the worker admits B exactly once despite a duplicate wake. Admission waits for fresh Owner approval bound to revision, digest and scope.',
        };
        reasons.push('original Owner question and missing-data feedback are not covered by #189');
      }
    }

    if (candidate) {
      const problem = waivers.length > 1 ? 'multiple Owner waivers for the required row' : waiverProblem(candidate);
      if (problem) reasons.push(problem);
      else if (row) waiver = candidate;
    }
    return {
      id,
      status: id === owner && waiver ? 'WAIVED' : 'GAP',
      verification_vector: row?.verification_vector ?? null,
      evidence,
      waiver,
      reasons,
    };
  });

  console.log(JSON.stringify({ revision, rows }, null, 2));
  if (rows.some(row => row.status === 'GAP')) process.exitCode = 1;
});
