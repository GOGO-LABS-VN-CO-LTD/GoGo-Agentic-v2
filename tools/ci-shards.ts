import { appendFileSync } from 'node:fs';

const temporalGate = 'Temporal integration';

// Candidate shards run on the static Blacksmith runner in ci.yml (TA-HOST-132).
export const integrationShards = [
  {
    name: 'integration-postgres-a',
    kind: 'postgres',
    script: 'test:it:a',
    title: 'PostgreSQL + pgvector persistence and restore',
    minimum: 214,
    requiredCases: [
      '#415/A-01 dispatched pilot turns keep their slot',
      '#415/A-04 authenticated pre-start readback controls critic retirement',
      '#441/A-03 transition receipt writes require the pilot provision login',
      '#350/A-01 Telegram checkpoint baseline requires the pilot provision login',
      '#450/A-02 pre-plan close SQL requires the pilot control login',
      '#454/A-01 caller grant receipts require the pilot provision login',
      '#454/A-02 create predecessor migration preserves historical caller receipts',
    ],
    gate: 'Reject a skipped or empty integration run',
    runner: 'blacksmith',
  },
  {
    name: 'integration-postgres-b-publication',
    kind: 'postgres',
    script: 'test:it:b:publication',
    title: 'PostgreSQL G5 publication',
    minimum: 20,
    requiredCases: [
      '#415/A-03 publication requires a bound publisher',
      '#415/A-06 publication evidence requires the independent reader',
      '#443/A1 provisioning login cannot write verifier receipts',
      '#443/A1 signed verifier proof binds the receipt and conflicts preserve the original',
      '#443/A1 verifier ingest serializes with production revoke',
      '#351 G5 CLI Telegram binding and concurrent run conflict',
      '#351 G5 CLI Telegram binding and concurrent topic conflict',
    ],
    gate: 'Reject a skipped or empty integration run',
    runner: 'blacksmith',
  },
  {
    name: 'integration-postgres-b-recovery',
    kind: 'postgres',
    script: 'test:it:b:recovery',
    title: 'PostgreSQL G5 recovery',
    minimum: 11,
    requiredCases: [
      '#415/A-02 Owner quarantine resolution requires trusted proof',
      '#415/A-05 abandon decision belongs to its Owner command',
      '#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
    ],
    gate: 'Reject a skipped or empty integration run',
    runner: 'blacksmith',
  },
  {
    name: 'integration-postgres-c',
    kind: 'postgres',
    script: 'test:it:c',
    title: 'PostgreSQL G5 ordered pilot admission',
    minimum: 8,
    requiredCases: [
      '#352 Telegram host lease and conflict stop',
      '#352 Telegram host gate fences dispatch and reply',
      '#352 Telegram host release pin, bot custody and log redaction',
    ],
    gate: 'Reject a skipped or empty integration run',
    runner: 'blacksmith',
  },
  {
    name: 'integration-temporal-lifecycle',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-lifecycle:it',
    title: 'Temporal 1.32.2 and PostgreSQL durable Goal lifecycle',
    minimum: 39,
    runner: 'blacksmith',
  },
  {
    name: 'integration-temporal-pilot-dispatch-planner',
    kind: 'temporal',
    script: 'test:temporal-pilot-planner-only:it',
    title: 'Temporal G5 pilot dispatch and planner',
    minimum: 16,
    gate: temporalGate,
    runner: 'blacksmith',
  },
  {
    name: 'integration-temporal-pilot-transition-close',
    kind: 'temporal',
    script: 'test:temporal-pilot-transition-close:it',
    title: 'Temporal G5 pilot transition and close',
    minimum: 13,
    gate: temporalGate,
    runner: 'blacksmith',
  },
  {
    name: 'integration-temporal-pilot-critique',
    kind: 'temporal',
    script: 'test:temporal-pilot-critique:it',
    title: 'Temporal G5 pilot critique',
    minimum: 25,
    gate: temporalGate,
    runner: 'blacksmith',
  },
  {
    name: 'integration-temporal-workflow',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-workflow:it',
    title: 'Workflow behavior on the pinned Temporal server',
    minimum: 15,
    runner: 'blacksmith',
  },
  {
    // R03 2b (F-04): Brain reauthorization through the reasoning Activity on the pinned server.
    name: 'integration-temporal-brain',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-brain:it',
    title: 'F-04 Brain reauthorization through Temporal on the pinned server',
    minimum: 2,
    runner: 'blacksmith',
  },
  {
    // BR-20 PR1 (Owner ci-policy 2026-11-25): stock Temporal privilege oracle. Minimum = the nine
    // direct probe subtests, one per design §2 full method, so a dropped probe turns the gate red.
    name: 'integration-temporal-br20',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-br20:it',
    title: 'BR-20 stock Temporal privilege oracle with PostgreSQL and native Worker',
    minimum: 9,
    runner: 'blacksmith',
  },
  {
    name: 'integration-launcher',
    kind: 'launcher',
    gate: 'Supervised read-only launcher integration',
    runner: 'blacksmith',
  },
  {
    // G5 #18 slice 1 (design Rev 2, Owner-go 2026-11-22): supervised stop on real Docker.
    name: 'integration-g5-stop',
    kind: 'g5',
    gate: 'G5 stop gate',
    script: 'test:g5-stop:it',
    title: 'G5 supervised stop',
    minimum: 12,
    requiredCase: 'VerifiedStopUnder20ContendedRuns',
    // Linux only: the descendant oracle reads host /proc (test/integration/execution-stop.test.ts:41-49, 93).
    runner: 'blacksmith',
  },
  {
    // G5 #19 slice 2: full-migration PostgreSQL lease fencing and linked-worktree recovery.
    name: 'integration-g5-workspace',
    kind: 'g5',
    gate: 'G5 workspace gate',
    script: 'test:g5-workspace:it',
    title: 'G5 workspace ownership',
    minimum: 10,
    requiredCase: 'FixRoundResumesSameSessionAndTree',
    runner: 'blacksmith',
  },
] as const;

if (import.meta.main) {
  const output = `integration_matrix=${JSON.stringify({ include: integrationShards })}\n`;
  const { GITHUB_OUTPUT } = process.env;
  if (GITHUB_OUTPUT) appendFileSync(GITHUB_OUTPUT, output);
  else process.stdout.write(output);
}
