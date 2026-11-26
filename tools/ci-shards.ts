import { appendFileSync } from 'node:fs';

const temporalGate = 'Temporal integration';

/**
 * Where a shard runs (issue #132, Owner 2026-11-25 TEMPORARY until GitHub billing recovers; revert before the
 * supervised pilot). `pool` = the self-hosted macOS ARM64 `gogo-pool` job `integration-suite`; anything else,
 * including a missing field, = the Blacksmith Linux job `integration-suite-linux`. A new shard therefore lands
 * on Blacksmith unless someone shows it runs on macOS and names `pool` here.
 */
export type ShardRunner = 'pool' | 'blacksmith';

export const integrationShards = [
  {
    name: 'integration-postgres',
    kind: 'postgres',
    gate: 'Reject a skipped or empty integration run',
    // After #142 a different database-time case failed on each pool run (reasoning windows, ticket expiry,
    // receipt order; #144). Suspected cause, not measured: PostgreSQL time in the Colima VM drifting from
    // the host clock or stepping back. Linux shares one kernel clock. Owner 2026-11-27.
    runner: 'blacksmith',
  },
  {
    name: 'integration-temporal-lifecycle',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-lifecycle:it',
    title: 'Temporal 1.32.2 and PostgreSQL durable Goal lifecycle',
    minimum: 23,
    runner: 'pool',
  },
  {
    name: 'integration-temporal-workflow',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-workflow:it',
    title: 'Workflow behavior on the pinned Temporal server',
    minimum: 15,
    // Compares the host clock with a timer set by the Temporal server inside the Colima VM; any VM lead
    // fires the timer early (CI #135, also after chrony). Linux shares one kernel clock. Owner 2026-11-25.
    runner: 'blacksmith',
  },
  {
    // R03 2b (F-04): Brain reauthorization through the reasoning Activity on the pinned server.
    name: 'integration-temporal-brain',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-brain:it',
    title: 'F-04 Brain reauthorization through Temporal on the pinned server',
    minimum: 1,
    runner: 'pool',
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
    // Same Temporal/PostgreSQL testcontainers as the other Temporal shards; host openssl (LibreSSL -addext
    // checked) and python3; the receipt records darwin runtime (test/integration/br20-stock.test.ts:560).
    runner: 'pool',
  },
  {
    name: 'integration-launcher',
    kind: 'launcher',
    gate: 'Supervised read-only launcher integration',
    // Not measured on macOS: /usr/bin/docker default, host tmpdir bind read by uid 10001 through the Mac VM.
    runner: 'blacksmith',
  },
  {
    // G5 #18 slice 1 (design Rev 2, Owner-go 2026-11-22): supervised stop on real Docker.
    name: 'integration-g5-stop',
    kind: 'g5',
    gate: 'G5 stop gate',
    script: 'test:g5-stop:it',
    title: 'G5 supervised stop',
    minimum: 5,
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
    minimum: 5,
    requiredCase: 'FixRoundResumesSameSessionAndTree',
    // PostgreSQL container + host git; the darwin worktree/swap path is covered by test/execution/workspaces.test.ts.
    runner: 'pool',
  },
] as const;

/** The two static-runner matrices; `runs-on` stays static (test/tools/workflow-runners.test.ts). */
export function integrationMatrices(shards: readonly { name: string; runner?: ShardRunner }[] = integrationShards) {
  const pool = shards.filter(shard => shard.runner === 'pool');
  const linux = shards.filter(shard => shard.runner !== 'pool');
  // GitHub rejects an empty matrix; fail in scope with a reason instead of an opaque job error.
  if (!pool.length || !linux.length) throw new Error('Each integration runner needs at least one shard');
  return { pool: { include: pool }, linux: { include: linux } };
}

if (import.meta.main) {
  const { pool, linux } = integrationMatrices();
  const output = `integration_matrix_pool=${JSON.stringify(pool)}\nintegration_matrix_linux=${JSON.stringify(linux)}\n`;
  const { GITHUB_OUTPUT } = process.env;
  if (GITHUB_OUTPUT) appendFileSync(GITHUB_OUTPUT, output);
  else process.stdout.write(output);
}
