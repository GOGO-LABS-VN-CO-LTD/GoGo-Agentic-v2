import { appendFileSync } from 'node:fs';

const temporalGate = 'Temporal integration';

export const integrationShards = [
  {
    name: 'integration-postgres',
    kind: 'postgres',
    gate: 'Reject a skipped or empty integration run',
  },
  {
    name: 'integration-temporal-lifecycle',
    kind: 'temporal',
    gate: temporalGate,
    script: 'test:temporal-lifecycle:it',
    title: 'Temporal 1.32.2 and PostgreSQL durable Goal lifecycle',
    minimum: 23,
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
    minimum: 1,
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
    minimum: 5,
    requiredCase: 'VerifiedStopUnder20ContendedRuns',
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
  },
] as const;

if (import.meta.main) {
  const matrix = JSON.stringify({ include: integrationShards });
  const { GITHUB_OUTPUT } = process.env;
  if (GITHUB_OUTPUT) appendFileSync(GITHUB_OUTPUT, `integration_matrix=${matrix}\n`);
  else console.log(matrix);
}
