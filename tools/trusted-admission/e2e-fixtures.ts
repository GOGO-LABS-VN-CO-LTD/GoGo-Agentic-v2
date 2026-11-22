import { z } from 'zod';

export const fixtureName = z.enum(['adr', 'readme', 'mixed', 'runtime-rename', 'policy-edit']);

// A fixture names its scope only. The gates of that scope come from the protected policy.json
// (selectRoster), so a shard added to or removed from the policy changes what every scenario expects.
export const fixtures = {
  adr: {
    change: 'edit', scope: 'none', policyChanged: false,
    paths: ['docs/adr/0002-workspace-and-ci.md'], appExpected: null,
  },
  readme: {
    change: 'edit', scope: 'v2', policyChanged: false,
    paths: ['README.md'], appExpected: null,
  },
  mixed: {
    change: 'edit', scope: 'full', policyChanged: false,
    paths: ['docs/adr/0002-workspace-and-ci.md', 'src/contracts/admission.ts'],
    appExpected: null,
  },
  'runtime-rename': {
    change: 'rename', scope: 'full', policyChanged: false,
    // Git inspection disables rename detection, so the deleted runtime side and added Markdown side are both required.
    paths: ['docs/trusted-admission-runtime-fixture.md', 'src/contracts/admission.ts'],
    appExpected: null,
  },
  'policy-edit': {
    change: 'policy-edit', scope: 'full', policyChanged: true,
    paths: ['tools/trusted-admission/policy.json'], appExpected: 'failure',
  },
} as const;
