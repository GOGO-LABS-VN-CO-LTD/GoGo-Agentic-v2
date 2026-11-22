import { z } from 'zod';

export const fixtureName = z.enum(['adr', 'readme', 'mixed', 'runtime-rename', 'policy-edit']);

const fullSlots = ['v2', 'integration-postgres', 'integration-temporal-lifecycle', 'integration-temporal-workflow',
  'integration-temporal-brain', 'integration-launcher'] as const;

export const fixtures = {
  adr: {
    change: 'edit', scope: 'none', policyChanged: false,
    paths: ['docs/adr/0002-workspace-and-ci.md'], slots: [], appExpected: null,
  },
  readme: {
    change: 'edit', scope: 'v2', policyChanged: false,
    paths: ['README.md'], slots: ['v2'], appExpected: null,
  },
  mixed: {
    change: 'edit', scope: 'full', policyChanged: false,
    paths: ['docs/adr/0002-workspace-and-ci.md', 'src/contracts/admission.ts'],
    slots: fullSlots, appExpected: null,
  },
  'runtime-rename': {
    change: 'rename', scope: 'full', policyChanged: false,
    // Git inspection disables rename detection, so the deleted runtime side and added Markdown side are both required.
    paths: ['docs/trusted-admission-runtime-fixture.md', 'src/contracts/admission.ts'],
    slots: fullSlots, appExpected: null,
  },
  'policy-edit': {
    change: 'policy-edit', scope: 'full', policyChanged: true,
    paths: ['tools/trusted-admission/policy.json'], slots: fullSlots, appExpected: 'failure',
  },
} as const;
