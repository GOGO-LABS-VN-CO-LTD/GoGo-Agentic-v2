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
    name: 'integration-launcher',
    kind: 'launcher',
    gate: 'Supervised read-only launcher integration',
  },
] as const;

if (import.meta.main) {
  const matrix = JSON.stringify({ include: integrationShards });
  const { GITHUB_OUTPUT } = process.env;
  if (GITHUB_OUTPUT) appendFileSync(GITHUB_OUTPUT, `integration_matrix=${matrix}\n`);
  else console.log(matrix);
}
