import { mock } from 'node:test';

if (process.argv[1]?.endsWith('/test/integration/postgres-a-entry.test.ts')) {
  Object.defineProperty(process, 'platform', { value: 'linux' });
  // Keep the real entry-point registration while avoiding Docker in the probe.
  mock.module(new URL('../integration/rootless-publish-port.ts', import.meta.url), {
    namedExports: { rootlessPublishPortCase: () => Promise.resolve() },
  });
}
