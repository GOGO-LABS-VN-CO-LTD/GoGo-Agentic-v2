import { appendFileSync } from 'node:fs';

const temporalGate = 'Temporal integration';

// The same unit command also runs in the admission guest as user 'admission'.
const v2GuestCases = [
  'TA2-F-01 admission cannot edit the source DAG and can overwrite its dist copy',
  'GOGO-82 production Git still refuses the root-owned checkout in the admission guest',
] as const;

export const v2UnitShards = [
  {
    name: 'integration-v2-unit-a',
    kind: 'unit',
    script: 'test:v2:a',
    title: 'V2 unit A',
    conditionalCases: [],
    minimum: 1309,
    skipped: 53,
    gate: 'Run V2 unit A',
  },
  {
    name: 'integration-v2-unit-b',
    kind: 'unit',
    script: 'test:v2:b',
    title: 'V2 unit B',
    conditionalCases: v2GuestCases,
    minimum: 1688,
    skipped: 68,
    gate: 'Run V2 unit B',
  },
] as const;

export const verificationShard = {
  name: 'v2-verify', kind: 'verify', script: 'check:verify', gate: 'Verify V2 guards and build',
} as const;

export const v2Shards = [verificationShard, ...v2UnitShards] as const;

export function v2UnitShard(slot: string) {
  return v2UnitShards.find(shard => shard.name === slot);
}

export const integrationShards = [
  {
    name: 'integration-postgres-a-entry',
    kind: 'postgres',
    script: 'test:it:a:entry',
    title: 'PostgreSQL + pgvector admission entry',
    minimum: 12,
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
  },
  {
    name: 'integration-postgres-a',
    kind: 'postgres',
    script: 'test:it:a',
    title: 'PostgreSQL + pgvector persistence and restore',
    minimum: 203,
    requiredCases: ['G4 #272 Telegram catalog replay with PostgreSQL'],
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-postgres-b-publication',
    kind: 'postgres',
    script: 'test:it:b:publication',
    title: 'PostgreSQL G5 publication',
    minimum: 12,
    requiredCases: [
      '#415/A-03 publication requires a bound publisher',
      '#415/A-06 publication evidence requires the independent reader',
      '#443/A1 provisioning login cannot write verifier receipts',
      '#443/A1 signed verifier proof binds the receipt and conflicts preserve the original',
      '#443/A1 verifier ingest serializes with production revoke',
      '#504 P06 saved work binds P07 publication input',
    ],
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-postgres-b-publication-reconcile',
    kind: 'postgres',
    script: 'test:it:b:publication:reconcile',
    title: 'PostgreSQL G5 publication reconciliation',
    minimum: 10,
    requiredCases: [
      '#351 G5 CLI Telegram binding and concurrent run conflict',
      '#351 G5 CLI Telegram binding and concurrent topic conflict',
      '#506 P08 independent readback binds the original publication receipt',
    ],
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-postgres-b-recovery',
    kind: 'postgres',
    script: 'test:it:b:recovery',
    title: 'PostgreSQL G5 recovery',
    minimum: 10,
    requiredCases: [
      '#415/A-02 Owner quarantine resolution requires trusted proof',
      '#415/A-05 abandon decision belongs to its Owner command',
    ],
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-postgres-b-recovery-resume',
    kind: 'postgres',
    script: 'test:it:b:recovery:resume',
    title: 'PostgreSQL G5 recovery resume',
    minimum: 7,
    requiredCases: [
      '#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
      '#497 Owner releases a stopped claim after caller grant expiry',
      '#499 Owner releases pre-publish denials with zero publication effects',
      '#538 G5 resumes the same run after pre-publish denial',
      '#545 G5 reissues expired caller grants without a deployment transition',
      '#544 G5 resumes a pre-#503 denial with Owner proof',
      '#587 G5 resumes the CP2 tuple after three renewals',
    ],
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-postgres-c',
    kind: 'postgres',
    script: 'test:it:c',
    title: 'PostgreSQL G5 ordered pilot admission',
    minimum: 11,
    requiredCases: [
      '#352 Telegram host lease and conflict stop',
      '#352 Telegram host gate fences dispatch and reply',
      '#352 Telegram host release pin, bot custody and log redaction',
      '#354 feedback records both note types',
      '#354 feedback replay and rollback are atomic',
      '#354 feedback rejects stale and unbound reviews',
    ],
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-temporal-lifecycle',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-lifecycle:it',
    title: 'Temporal 1.32.2 and PostgreSQL durable Goal lifecycle',
    minimum: 39,
  },
  {
    name: 'integration-temporal-pilot-dispatch-planner',
    kind: 'temporal',
    script: 'test:temporal-pilot-planner-only:it',
    title: 'Temporal G5 pilot dispatch and planner',
    minimum: 17,
    gate: temporalGate,
  },
  {
    name: 'integration-temporal-pilot-transition-close',
    kind: 'temporal',
    script: 'test:temporal-pilot-transition-close:it',
    title: 'Temporal G5 pilot transition and close',
    minimum: 13,
    gate: temporalGate,
  },
  {
    name: 'integration-temporal-pilot-critique-a',
    kind: 'temporal',
    script: 'test:temporal-pilot-critique-a:it',
    title: 'Temporal G5 pilot critique A',
    minimum: 12,
    gate: temporalGate,
  },
  {
    name: 'integration-temporal-pilot-critique-b',
    kind: 'temporal',
    script: 'test:temporal-pilot-critique-b:it',
    title: 'Temporal G5 pilot critique B',
    minimum: 13,
    gate: temporalGate,
  },
  {
    name: 'integration-temporal-workflow',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-workflow:it',
    title: 'Workflow behavior on the pinned Temporal server',
    minimum: 15,
  },
  {
    // R03 2b (F-04): Brain reauthorization through the reasoning Activity on the pinned server.
    name: 'integration-temporal-brain',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-brain:it',
    title: 'F-04 Brain reauthorization through Temporal on the pinned server',
    minimum: 2,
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
  },
  {
    // #576 B1 F-05 Cognee oracle on the real stack (deploy/cognee/f05/run-oracle.sh: pinned gate image, PostgreSQL,
    // mTLS front). Minimum = direct cases of the named oracle suite: 21 F-05 cases (probe 14, run 51860761118) + the
    // 5 migration-0111 ledger cases folded into it (brain-receiver-ledger.ts registerLedgerCases) + the 8 real-Temporal
    // cases of commit 4b (brain-f05-temporal-cases.ts, night/brainb1-4b-design-r2.md) + the F-04 pre-read cell (first
    // protected read held past D, B1 fix round 1) = 35.
    name: 'integration-cognee',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:cognee:it',
    title: 'B1 F-05 Cognee oracle: native auth, SNI and registration on the real stack',
    minimum: 35,
  },
  {
    name: 'integration-launcher',
    kind: 'launcher',
    gate: 'Supervised read-only launcher integration',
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
  },
  {
    // G5 #19 slice 2: full-migration PostgreSQL lease fencing and linked-worktree recovery.
    name: 'integration-g5-workspace',
    kind: 'g5',
    gate: 'G5 workspace gate',
    script: 'test:g5-workspace:it',
    title: 'G5 workspace ownership',
    minimum: 11,
    requiredCase: 'FixRoundResumesSameSessionAndTree',
    requiredCases: ['G4 #272 Telegram catalog poll and publication replay'],
  },
] as const;

if (import.meta.main) {
  const { GITHUB_OUTPUT, INTEGRATION_RUNNER } = process.env;
  const runner = INTEGRATION_RUNNER || 'ubuntu-24.04';
  const include = integrationShards.map(shard => ({ ...shard, runner }));
  const v2 = v2Shards.map(shard => ({ ...shard, runner }));
  const output = `v2_matrix=${JSON.stringify({ include: v2 })}\nintegration_matrix=${JSON.stringify({ include })}\n`;
  if (GITHUB_OUTPUT) appendFileSync(GITHUB_OUTPUT, output);
  else process.stdout.write(output);
}
