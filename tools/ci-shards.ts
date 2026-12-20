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
    minimum: 1015,
    skipped: 47,
    gate: 'Run V2 unit A',
  },
  {
    name: 'integration-v2-unit-b',
    kind: 'unit',
    script: 'test:v2:b',
    title: 'V2 unit B',
    conditionalCases: v2GuestCases,
    minimum: 1610,
    skipped: 62,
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
    minimum: 202,
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-postgres-b-publication',
    kind: 'postgres',
    script: 'test:it:b:publication',
    title: 'PostgreSQL G5 publication',
    minimum: 11,
    requiredCases: [
      '#415/A-03 publication requires a bound publisher',
      '#415/A-06 publication evidence requires the independent reader',
      '#443/A1 provisioning login cannot write verifier receipts',
      '#443/A1 signed verifier proof binds the receipt and conflicts preserve the original',
      '#443/A1 verifier ingest serializes with production revoke',
    ],
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-postgres-b-publication-reconcile',
    kind: 'postgres',
    script: 'test:it:b:publication:reconcile',
    title: 'PostgreSQL G5 publication reconciliation',
    minimum: 9,
    requiredCases: [
      '#351 G5 CLI Telegram binding and concurrent run conflict',
      '#351 G5 CLI Telegram binding and concurrent topic conflict',
    ],
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-postgres-b-recovery',
    kind: 'postgres',
    script: 'test:it:b:recovery',
    title: 'PostgreSQL G5 recovery',
    minimum: 13,
    requiredCases: [
      '#415/A-02 Owner quarantine resolution requires trusted proof',
      '#415/A-05 abandon decision belongs to its Owner command',
      '#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
      '#497 Owner releases a stopped claim after caller grant expiry',
      '#499 Owner releases pre-publish denials with zero publication effects',
    ],
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-postgres-c',
    kind: 'postgres',
    script: 'test:it:c',
    title: 'PostgreSQL G5 ordered pilot admission',
    minimum: 5,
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
    minimum: 10,
    requiredCase: 'FixRoundResumesSameSessionAndTree',
  },
] as const;

type SplitChild = {
  slot: string;
  kind: 'tap';
  splitFrom: string;
  requiresActive?: true;
  script: string;
  title: string;
  minimum: number;
} & ({ pilotCases: readonly string[]; requiredCases?: never } |
  { requiredCases: readonly string[]; pilotCases?: never });

// Each entry declares one partition of a protected parent. Keep these out of the CI matrix.
export const protectedIntegrationSplits: readonly { destinations: readonly [SplitChild, SplitChild, ...SplitChild[]] }[] = [
  // #458 kept the planner slot ID and staged transition-close before lowering its minimum.
  {
    destinations: [
      {
        slot: 'integration-temporal-pilot-dispatch-planner',
        kind: 'tap',
        splitFrom: 'integration-temporal-pilot-dispatch-planner',
        script: 'test:temporal-pilot-planner-only:it',
        title: 'Temporal G5 pilot dispatch and planner',
        minimum: 16,
        pilotCases: [
          '#245 G5 approved pilot task reaches durable dispatchability',
          '#327 production dispatch preload keeps the off-host attempt bound through replay',
          '#382 Temporal replacement worker recovers claim and custody receipts',
          '#384 G5 terminal policy projects abandon and cancellation through the Goal worker',
          '#383 G5 material revision preserves the logical run and requires fresh approval',
          '#383 G5 unrelated base movement preserves the approved revision',
          '#383 G5 forged base refresh cannot move the publish base',
          'F-06 G5 exported manifest denies out-of-scope workload changes',
          'G5 worker proof is denied on an upgraded deployment before explicit commission',
          '#331 G5 prepare binds a loopback planner settlement before critique',
          '#331 G5 Owner approval rejects a revoked planner grant snapshot',
          '#331 G5 restart retains an ambiguous planner reservation without a second call',
          '#331 G5 rejects a different served model before candidate custody',
          '#331 G5 credential and switch refusals happen before provider start',
          '#331 G5 restart settles a retained authenticated planner response once',
          '#374 G5 prepare grants a fresh turn to an old Goal',
        ],
      },
      {
        slot: 'integration-temporal-pilot-transition-close',
        kind: 'tap',
        splitFrom: 'integration-temporal-pilot-dispatch-planner',
        requiresActive: true,
        script: 'test:temporal-pilot-transition-close:it',
        title: 'Temporal G5 pilot transition and close',
        minimum: 12,
        pilotCases: [
          '#441 Owner transition preserves and completes the original pilot RUN',
          '#441 Owner transition rejects drift and serializes receipt commits',
          '#443 G5 publish denies a revoked verifier until the same tuple is signed again',
          '#443 G5 publish denies an expired verifier until the same tuple is signed again',
          '#450 pre-plan close rejects invalid Owner proof and Temporal lineage',
          '#450 start_reasoning and pre-plan cancel serialize under the Goal lock',
          '#450 retry resumes a committed cancel before projection',
          '#450 retry waits for Temporal completion after finish_cancel commits',
          '#450 closes the old Goal before transitioning the approved RUN',
          '#450 pre-plan close refuses durable work and recovery at both steps',
          '#450 pre-plan cancel waits for a slow worker with an expired grant',
          '#450 pre-plan cancel times out when the worker never polls',
        ],
      },
    ],
  },
  {
    destinations: [
      {
        slot: 'integration-postgres-b-recovery-a',
        kind: 'tap',
        splitFrom: 'integration-postgres-b-recovery',
        script: 'test:it:b:recovery:a',
        title: 'PostgreSQL G5 recovery A',
        minimum: 6,
        requiredCases: [
          '#415/A-02 Owner quarantine resolution requires trusted proof',
          '#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
          '#497 Owner releases a stopped claim after caller grant expiry',
        ],
      },
      {
        slot: 'integration-postgres-b-recovery-b',
        kind: 'tap',
        splitFrom: 'integration-postgres-b-recovery',
        script: 'test:it:b:recovery:b',
        title: 'PostgreSQL G5 recovery B',
        minimum: 7,
        requiredCases: [
          '#415/A-05 abandon decision belongs to its Owner command',
          '#499 Owner releases pre-publish denials with zero publication effects',
        ],
      },
    ],
  },
  {
    destinations: [
      {
        slot: 'integration-temporal-pilot-dispatch-planner-a',
        kind: 'tap',
        splitFrom: 'integration-temporal-pilot-dispatch-planner',
        script: 'test:temporal-pilot-dispatch-planner-a:it',
        title: 'Temporal G5 pilot dispatch and planner A',
        minimum: 10,
        pilotCases: [
          '#245 G5 approved pilot task reaches durable dispatchability',
          '#327 production dispatch preload keeps the off-host attempt bound through replay',
          '#384 G5 terminal policy projects abandon and cancellation through the Goal worker',
          '#331 G5 prepare binds a loopback planner settlement before critique',
          '#331 G5 Owner approval rejects a revoked planner grant snapshot',
          '#331 G5 restart retains an ambiguous planner reservation without a second call',
          '#331 G5 rejects a different served model before candidate custody',
          '#331 G5 credential and switch refusals happen before provider start',
          '#331 G5 restart settles a retained authenticated planner response once',
          '#374 G5 prepare grants a fresh turn to an old Goal',
        ],
      },
      {
        slot: 'integration-temporal-pilot-dispatch-planner-b',
        kind: 'tap',
        splitFrom: 'integration-temporal-pilot-dispatch-planner',
        script: 'test:temporal-pilot-dispatch-planner-b:it',
        title: 'Temporal G5 pilot dispatch and planner B',
        minimum: 7,
        pilotCases: [
          '#382 Temporal replacement worker recovers claim and custody receipts',
          '#383 G5 material revision preserves the logical run and requires fresh approval',
          '#497 Owner closes an approved Goal before admission',
          '#383 G5 unrelated base movement preserves the approved revision',
          '#383 G5 forged base refresh cannot move the publish base',
          'F-06 G5 exported manifest denies out-of-scope workload changes',
          'G5 worker proof is denied on an upgraded deployment before explicit commission',
        ],
      },
    ],
  },
  {
    destinations: [
      {
        slot: 'integration-temporal-pilot-transition-close-a',
        kind: 'tap',
        splitFrom: 'integration-temporal-pilot-transition-close',
        script: 'test:temporal-pilot-transition-close-a:it',
        title: 'Temporal G5 pilot transition and close A',
        minimum: 6,
        pilotCases: [
          '#441 Owner transition preserves and completes the original pilot RUN',
          '#441 Owner transition rejects drift and serializes receipt commits',
          '#443 G5 publish denies a revoked verifier until the same tuple is signed again',
          '#450 pre-plan close rejects invalid Owner proof and Temporal lineage',
          '#450 pre-plan cancel waits for a slow worker with an expired grant',
          '#450 pre-plan cancel times out when the worker never polls',
        ],
      },
      {
        slot: 'integration-temporal-pilot-transition-close-b',
        kind: 'tap',
        splitFrom: 'integration-temporal-pilot-transition-close',
        script: 'test:temporal-pilot-transition-close-b:it',
        title: 'Temporal G5 pilot transition and close B',
        minimum: 7,
        pilotCases: [
          '#350 Telegram cutover preserves history and resumes one committed checkpoint',
          '#443 G5 publish denies an expired verifier until the same tuple is signed again',
          '#450 start_reasoning and pre-plan cancel serialize under the Goal lock',
          '#450 retry resumes a committed cancel before projection',
          '#450 retry waits for Temporal completion after finish_cancel commits',
          '#450 closes the old Goal before transitioning the approved RUN',
          '#450 pre-plan close refuses durable work and recovery at both steps',
        ],
      },
    ],
  },
];

if (import.meta.main) {
  const { GITHUB_OUTPUT, INTEGRATION_RUNNER } = process.env;
  const runner = INTEGRATION_RUNNER || 'ubuntu-24.04';
  const include = integrationShards.map(shard => ({ ...shard, runner }));
  const v2 = v2Shards.map(shard => ({ ...shard, runner }));
  const output = `v2_matrix=${JSON.stringify({ include: v2 })}\nintegration_matrix=${JSON.stringify({ include })}\n`;
  if (GITHUB_OUTPUT) appendFileSync(GITHUB_OUTPUT, output);
  else process.stdout.write(output);
}
