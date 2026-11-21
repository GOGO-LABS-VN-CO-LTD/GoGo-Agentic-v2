import assert from 'node:assert/strict';

export const branchFact = /^(?:- Branches: )?(`?)develop\1 (?:integrates group PRs|is the integration branch)(?:;|\.?$)/m;
export const readinessFact = /^(?:- Status: )?(\*\*)?not (?:yet )?production[- ]ready\1\.?$/im;

export function assertReadmePreflight(readme: string): void {
  assert.match(readme, branchFact, 'pinned README fixture is missing the integration branch statement');
  assert.match(readme, readinessFact, 'pinned README fixture is missing the production-readiness statement');
}
