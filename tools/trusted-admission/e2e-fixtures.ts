import { z } from 'zod';

export const fixtureName = z.enum(['adr', 'readme', 'mixed']);

export const fixtures = {
  adr: { scope: 'none', paths: ['docs/adr/0002-workspace-and-ci.md'], slots: [] },
  readme: { scope: 'v2', paths: ['README.md'], slots: ['v2'] },
  mixed: {
    scope: 'full',
    paths: ['docs/adr/0002-workspace-and-ci.md', 'src/contracts/admission.ts'],
    slots: ['v2', 'integration-postgres', 'integration-temporal-lifecycle', 'integration-temporal-workflow',
      'integration-temporal-brain', 'integration-launcher'],
  },
} as const;
