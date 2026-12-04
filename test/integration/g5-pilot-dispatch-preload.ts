import { isMainThread } from 'node:worker_threads';

if (isMainThread) {
  const configFile = process.env.G5_TEST_PLANNER_CONFIG;
  const fixture = process.env.G5_TEST_DISPATCH_FIXTURE;
  const { pilotPlannerModuleAvailable, setupChild } = await import('./g5-pilot-dispatch.ts');
  if (configFile && await pilotPlannerModuleAvailable()) {
    const { readFile } = await import('node:fs/promises');
    const { fileURLToPath } = await import('node:url');
    const { configurePilotPlanning } = await import('../../src/entry/g5-pilot-dispatch-config.ts');
    const { createPilotPlanning } = await import('../../src/entry/g5-pilot-planning.ts');
    const { ArtifactEncryption } = await import('../../src/persistence/brain.ts');
    const { postgresPool } = await import('../../src/persistence/postgres.ts');
    const { canonicalDigest } = await import('../../src/contracts/digests.ts');
    const config = JSON.parse(await readFile(configFile, 'utf8')) as import('../../tools/g5-pilot.ts').PilotConfig;
    const provision = postgresPool((await readFile(config.database.provision!, 'utf8')).trim(), 1, { allowExitOnIdle: true });
    process.once('beforeExit', () => { void provision.end(); });
    const loopback = new URL(process.env.G5_TEST_PLANNER_ROUTE!);
    const credentialFile = process.env.G5_TEST_PLANNER_KEY_FILE!;
    configurePilotPlanning(host => Promise.resolve(createPilotPlanning(host, {
      artifactPool: provision, encryption: new ArtifactEncryption(keyId =>
        Promise.resolve(keyId === 'pilot-artifact-key' ? Buffer.alloc(32, 71) : undefined)),
      keyId: 'pilot-artifact-key', window: 'pilot', costCenterId: 'pilot', billingAccountId: 'pilot',
      skillDigest: canonicalDigest('pilot-critique-skill'),
      credentialFile, forbiddenCredentialRoots: [fileURLToPath(new URL('../..', import.meta.url)), config.dispatch!.repository],
      loopback, enabled: () => Promise.resolve(process.env.G5_TEST_PLANNER_CLOSED !== '1'),
      effectiveConfig: () => Promise.resolve({ policy: config.policyDigest, route: loopback.href }),
    })));
  } else if (fixture) {
    await setupChild(fixture);
  }
}
