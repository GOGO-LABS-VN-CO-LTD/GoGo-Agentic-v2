import { isMainThread } from 'node:worker_threads';

if (isMainThread) {
  const configFile = process.env.G5_TEST_PLANNER_CONFIG;
  const fixture = process.env.G5_TEST_DISPATCH_FIXTURE;
  const { pilotPlannerModuleAvailable, setupChild } = await import('./g5-pilot-dispatch.ts');
  if (configFile && await pilotPlannerModuleAvailable()) {
    const { readFile } = await import('node:fs/promises');
    const { fileURLToPath } = await import('node:url');
    const { configurePilotPlanning } = await import('../../src/entry/g5-pilot-dispatch-config.ts');
    const { composePilotPlanning, readPilotOpenRouterKey } = await import('../../src/entry/g5-pilot-planning.ts');
    const { openRouterEndpoint, openRouterTurn } = await import('../../src/reasoning/api-turn.ts');
    const { ArtifactEncryption } = await import('../../src/persistence/brain.ts');
    const { postgresPool } = await import('../../src/persistence/postgres.ts');
    const { canonicalDigest } = await import('../../src/contracts/digests.ts');
    const config = JSON.parse(await readFile(configFile, 'utf8')) as import('../../tools/g5-pilot.ts').PilotConfig;
    const provision = postgresPool((await readFile(config.database.provision!, 'utf8')).trim(), 1, { allowExitOnIdle: true });
    process.once('beforeExit', () => { void provision.end(); });
    const loopback = new URL(process.env.G5_TEST_PLANNER_ROUTE!);
    if (loopback.protocol !== 'http:' || loopback.hostname !== '127.0.0.1' || !loopback.port
        || loopback.pathname !== '/api/v1/chat/completions' || loopback.search || loopback.hash
        || loopback.username || loopback.password) throw new Error('invalid_openrouter_test_route');
    const credentialFile = process.env.G5_TEST_PLANNER_KEY_FILE!;
    configurePilotPlanning(async host => {
      const planning = composePilotPlanning(host, {
        artifactPool: provision, encryption: new ArtifactEncryption(keyId =>
          Promise.resolve(keyId === 'pilot-artifact-key' ? Buffer.alloc(32, 71) : undefined)),
        keyId: 'pilot-artifact-key', window: 'pilot', costCenterId: 'pilot', billingAccountId: 'pilot',
        skillDigest: canonicalDigest('pilot-critique-skill'),
        enabled: () => Promise.resolve(process.env.G5_TEST_PLANNER_CLOSED !== '1'),
        effectiveConfig: () => Promise.resolve({ policy: config.policyDigest, route: loopback.href }),
      }, async () => openRouterTurn(await readPilotOpenRouterKey(credentialFile, [
        fileURLToPath(new URL('../..', import.meta.url)), process.cwd(), config.dispatch!.repository,
      ]), (endpoint, init) => {
        if (endpoint !== openRouterEndpoint) throw new Error('unexpected_openrouter_endpoint');
        return fetch(loopback, init);
      }));
      if (process.env.G5_TEST_PLANNER_CRITIQUE === '1') {
        const { confirmedCritique } = await import('../fixtures/critique.ts');
        if (!planning.critique) throw new Error('missing_fixture_critique');
        planning.critique.dispatch = {
          run: (_context, request) => Promise.resolve(confirmedCritique(request)),
          queueAndNotify: () => Promise.reject(new Error('critique queued')),
        };
      }
      return planning;
    });
  } else if (fixture) {
    await setupChild(fixture);
  }
}
