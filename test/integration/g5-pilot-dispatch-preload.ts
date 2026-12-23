import assert from 'node:assert/strict';
import { isMainThread } from 'node:worker_threads';

if (isMainThread) {
  const configFile = process.env.G5_TEST_PLANNER_CONFIG;
  const fixture = process.env.G5_TEST_DISPATCH_FIXTURE;
  const { pilotPlannerModuleAvailable, setupChild } = await import('./g5-pilot-dispatch.ts');
  if (configFile && await pilotPlannerModuleAvailable()) {
    const { appendFile, readFile } = await import('node:fs/promises');
    const { fileURLToPath } = await import('node:url');
    const { configurePilotPlanning, PilotBlocked } = await import('../../src/entry/g5-pilot-dispatch-config.ts');
    const { composePilotPlanning, readPilotOpenRouterKey } = await import('../../src/entry/g5-pilot-planning.ts');
    const { openRouterEndpoint, openRouterTurn } = await import('../../src/reasoning/api-turn.ts');
    const { loadRouteRegistry } = await import('../../src/reasoning/routes.ts');
    const { ArtifactEncryption } = await import('../../src/persistence/brain.ts');
    const { postgresPool, scopeKey, transaction, withConnection } = await import('../../src/persistence/postgres.ts');
    const { canonicalDigest } = await import('../../src/contracts/digests.ts');
    const config = JSON.parse(await readFile(configFile, 'utf8')) as import('../../tools/g5-pilot.ts').PilotConfig;
    const provision = postgresPool((await readFile(config.database.provision!, 'utf8')).trim(), 1, { allowExitOnIdle: true });
    process.once('beforeExit', () => { void provision.end(); });
    const reservationWindow = process.env.G5_TEST_RESERVATION_WINDOW;
    const crossWindow = process.env.G5_TEST_CROSS_WINDOW;
    const crash = process.env.G5_TEST_PLANNING_CRASH;
    if (crossWindow) {
      const { mock } = await import('node:test');
      const effects = await import('../../src/persistence/effects.ts');
      const admin = postgresPool((await readFile(process.env.G5_TEST_RESERVATION_ADMIN_DSN_FILE!, 'utf8')).trim(), 1,
        { allowExitOnIdle: true });
      process.once('beforeExit', () => { void admin.end(); });
      mock.module(new URL('../../src/persistence/effects.ts', import.meta.url).href, {
        namedExports: { ...effects, async startPilotPlanner(input: Parameters<typeof effects.startPilotPlanner>[0]) {
          assert.equal(input.window, reservationWindow);
          await assert.rejects(effects.startPilotPlanner({ ...input, window: crossWindow }),
            { message: 'pilot_planner_envelope_changed' });
          const { rows } = await withConnection(admin, sql => sql.query(`SELECT
            (SELECT count(*)::int FROM v2.g3_reservations WHERE (scope_id,invocation_id)=($1,$2)) AS reservations,
            (SELECT count(*)::int FROM v2.usage_ledger WHERE (scope_id,invocation_id)=($1,$2)) AS usage,
            (SELECT count(*)::int FROM v2.pilot_planner_turns WHERE (scope_id,goal_id)=($1,$3)) AS turns`,
          [scopeKey(input.path.scope), input.invocation.invocationId, input.path.goalId]));
          assert.deepEqual(rows, [{ reservations: 0, usage: 0, turns: 0 }]);
          process.stderr.write('fixture_cross_window_denied ' + input.window + ' → ' + crossWindow + '\n');
          return effects.startPilotPlanner(input);
        } },
      });
    }
    const loopback = reservationWindow ? undefined : new URL(process.env.G5_TEST_PLANNER_ROUTE!);
    if (loopback && (loopback.protocol !== 'http:' || loopback.hostname !== '127.0.0.1' || !loopback.port
        || loopback.pathname !== '/api/v1/chat/completions' || loopback.search || loopback.hash
        || loopback.username || loopback.password)) throw new Error('invalid_openrouter_test_route');
    const credentialFile = process.env.G5_TEST_PLANNER_KEY_FILE!;
    const { PilotCriticUnavailable } = await import('../../src/entry/g5-pilot-critique.ts').catch((error: unknown) => {
      if ((error as NodeJS.ErrnoException).code !== 'ERR_MODULE_NOT_FOUND') throw error;
      return { PilotCriticUnavailable: Error };
    });
    const mode = process.env.G5_TEST_PILOT_CRITIC;
    const trace = process.env.G5_TEST_PILOT_CRITIC_TRACE;
    const finalFenceQuery = mode === 'prestart-fence-retry' ? await (async () => {
      const { AsyncLocalStorage } = await import('node:async_hooks');
      const { mock } = await import('node:test');
      const { WorkflowClient } = await import('@temporalio/client');
      const { status } = await import('@grpc/grpc-js');
      const { STATE_QUERY } = await import('../../src/temporal/workflows/protocol.ts');
      const context = new AsyncLocalStorage<{ queries: number }>();
      type GetHandle = InstanceType<typeof WorkflowClient>['getHandle'];
      const getHandle = Reflect.get(WorkflowClient.prototype, 'getHandle');
      mock.method(WorkflowClient.prototype, 'getHandle', function (this: InstanceType<typeof WorkflowClient>,
        ...args: Parameters<GetHandle>) {
        const handle = getHandle.apply(this, args);
        const query = handle.query.bind(handle);
        handle.query = (name, ...args) => {
          const attempt = context.getStore();
          if (attempt && name === STATE_QUERY && ++attempt.queries === 1) {
            return Promise.reject(Object.assign(new Error('fixture query deadline'), {
              code: status.DEADLINE_EXCEEDED, details: 'fixture query deadline',
            }));
          }
          return query(name, ...args);
        };
        return handle;
      });
      return context;
    })() : undefined;
    const fixtureDsn = process.env.G5_TEST_PILOT_CRITIC_DSN;
    const fixtureAdmin = mode && fixtureDsn && trace ? postgresPool(fixtureDsn, 1, { allowExitOnIdle: true }) : undefined;
    process.once('beforeExit', () => { void fixtureAdmin?.end(); });
    configurePilotPlanning(async host => {
      const critic = fixtureAdmin && trace && host.custody ? {
        async enabled(stage?: 'publish') {
          if (mode === 'publish' && stage === 'publish') return false;
          if (mode === 'closed') return false;
          if (mode !== 'kill') return true;
          const result = await withConnection(fixtureAdmin, sql => sql.query(`SELECT 1 FROM v2.plan_critique_entries
            WHERE scope_id=$1 AND goal_id=$2 AND body->>'kind'='verdict'`, [scopeKey(host.scope), host.plan.goalId]));
          return result.rowCount === 0;
        },
        notify: (event: import('../../src/entry/g5-pilot-critique.ts').PilotCriticNotice) => host.custody!.notify(event),
        async prepare(_context: import('../../src/contracts/identity.ts').TenantContext,
          request: import('../../src/planning/critique.ts').CritiqueRequest, _prompt: string, signal: AbortSignal) {
          if (process.env.G5_TEST_PILOT_CRITIC_ROUTE_REVISION) {
            assert.equal(request.routeRevision, Number(process.env.G5_TEST_PILOT_CRITIC_ROUTE_REVISION));
          }
          if (crash === 'first-critic' && request.slot === 'architecture') process.kill(process.pid, 'SIGKILL');
          if (mode === 'busy' || mode === 'relay') throw new PilotCriticUnavailable('provider_busy');
          if (request.slot === 'architecture' && mode === 'grant') {
            await withConnection(fixtureAdmin, sql => sql.query(`UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1
              WHERE scope_id=$1 AND grant_id='pilot-critic'`, [scopeKey(host.scope)]));
          }
          if (request.slot === 'architecture' && mode === 'evidence') {
            await withConnection(fixtureAdmin, sql => sql.query(`UPDATE v2.source_acl SET export_allowed=false
              WHERE scope_id=$1 AND brain_id='g5-pilot-planning'`, [scopeKey(host.scope)]));
          }
          if (request.slot === 'architecture' && mode === 'window-expired') {
            const { setTimeout } = await import('node:timers/promises');
            const { rows: [window] } = await withConnection(fixtureAdmin, sql => sql.query(`SELECT
              (extract(epoch FROM (ends_at - clock_timestamp())) * 1000)::float8 AS remaining_ms
              FROM v2.reasoning_windows WHERE scope_id=$1 AND lane='g3'`, [scopeKey(host.scope)]));
            assert.ok(window && typeof window.remaining_ms === 'number');
            await setTimeout(Math.max(0, Math.ceil(window.remaining_ms)) + 100, undefined, { signal });
            const { rows: [after] } = await withConnection(fixtureAdmin, sql => sql.query(`SELECT
              ends_at <= clock_timestamp() AS ended FROM v2.reasoning_windows WHERE scope_id=$1 AND lane='g3'`,
            [scopeKey(host.scope)]));
            assert.equal(after?.ended, true);
          }
          if (request.slot !== 'ba' && mode === 'long-run') {
            // Age the finished turns and the run by 41 seconds per slot, so critique spans over 120 seconds
            // of database time without sleeping.
            await withConnection(fixtureAdmin, client => transaction(client, async sql => {
              await sql.query('SET LOCAL session_replication_role=replica');
              await sql.query(`UPDATE v2.pilot_critic_turns SET granted_at=granted_at-interval '41 seconds',
                started_at=started_at-interval '41 seconds', lease_expires_at=lease_expires_at-interval '41 seconds'
                WHERE scope_id=$1 AND goal_id=$2 AND lease_closed`, [scopeKey(host.scope), host.plan.goalId]);
              await sql.query(`UPDATE v2.pilot_critique_runs SET deadline=deadline-interval '41 seconds'
                WHERE scope_id=$1 AND goal_id=$2`, [scopeKey(host.scope), host.plan.goalId]);
            }));
          }
          if (request.slot === 'architecture' && mode === 'deadline') {
            await withConnection(fixtureAdmin, sql => sql.query(`UPDATE v2.pilot_critique_runs SET deadline=clock_timestamp()-interval '1 second'
              WHERE scope_id=$1 AND goal_id=$2`, [scopeKey(host.scope), host.plan.goalId]));
          }
          let started = false;
          return {
            async start(fence: Parameters<import('../../src/launcher/docker.ts').PreparedLaunch['start']>[0], lifetime: AbortSignal) {
              if (request.slot === 'architecture' && mode === 'final-grant') {
                await withConnection(fixtureAdmin, sql => sql.query(`UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1
                  WHERE scope_id=$1 AND grant_id='pilot-critic'`, [scopeKey(host.scope)]));
              }
              if (request.slot === 'architecture' && mode === 'final-evidence') {
                await withConnection(fixtureAdmin, sql => sql.query(`UPDATE v2.source_acl SET export_allowed=false
                  WHERE scope_id=$1 AND brain_id='g5-pilot-planning'`, [scopeKey(host.scope)]));
              }
              if (mode === 'prestart-retry') throw new Error('fixture_prestart_failure');
              await fence.checkLease(lifetime);
              if (finalFenceQuery && request.slot === 'ba') {
                // Scope the fault to the final check. The monitor and retry still reach Temporal.
                const attempt = { queries: 0 };
                assert(fence.beforeDispatch);
                await finalFenceQuery.run(attempt, () => fence.beforeDispatch!(lifetime));
                assert.equal(attempt.queries, 2);
              } else {
                await fence.beforeDispatch?.(lifetime);
              }
              started = true;
              await appendFile(trace, request.slot + '\n', { mode: 0o600 });
              if (mode === 'concurrent' && request.slot === 'ba') {
                const { setTimeout } = await import('node:timers/promises');
                await setTimeout(12_000, undefined, { signal: lifetime });
              }
              const citations = request.evidence.map(evidence => evidence.ref);
              const objections = mode === 'objection' && request.slot === 'security' ? [{
                severity: 'P0', reason: 'excess_authority', evidence: citations,
                affectedTaskIds: request.plan.tasks.map(task => task.path.taskId),
              }] : [];
              const result = { reviews: [{ discipline: request.slot, verdict: objections.length ? 'objected' : 'clear',
                citations, objections }] };
              const model = mode === 'wrong-model' ? 'other-claude-model' : request.route.model;
              const output = JSON.stringify({ type: 'result', result: JSON.stringify(result),
                is_error: false, session_id: 'pilot-' + request.turnId, modelUsage: { [model]: {} },
                usage: { input_tokens: 100, output_tokens: 54 } });
              return { code: 0, model: request.route.model, output, stderr: '' };
            },
            cleanup: () => Promise.resolve(mode !== 'cleanup-pending'),
            didStart: () => started,
          };
        },
      } : undefined;
      const planning = composePilotPlanning(host, {
        ...(process.env.V2_REASONING_ROUTE_REGISTRY && { routes: loadRouteRegistry() }),
        artifactPool: provision, encryption: new ArtifactEncryption(keyId =>
          Promise.resolve(keyId === 'pilot-artifact-key' ? Buffer.alloc(32, 71) : undefined)),
        keyId: 'pilot-artifact-key', ...(reservationWindow && { window: reservationWindow }), costCenterId: 'pilot', billingAccountId: 'pilot',
        skillDigest: canonicalDigest('pilot-critique-skill'),
        async enabled() {
          if (crash === 'pending') {
            assert.ok(fixtureAdmin);
            const pending = await withConnection(fixtureAdmin, sql => sql.query(`SELECT 1 FROM v2.pilot_planner_turns
              WHERE (scope_id,goal_id)=($1,$2) AND dispatch_state='pending'`, [scopeKey(host.scope), host.plan.goalId]));
            if (pending.rowCount === 1) process.kill(process.pid, 'SIGKILL');
          }
          return process.env.G5_TEST_PLANNER_CLOSED !== '1';
        },
        ...(critic && { critic }),
        effectiveConfig: () => Promise.resolve({ policy: config.policyDigest, route: loopback?.href ?? openRouterEndpoint }),
      }, async () => {
        if (process.env.G5_TEST_WINDOW_APPROVAL === '1') return (role, prompt, signal) => {
          const { draft } = JSON.parse(prompt.slice(prompt.indexOf('\n') + 1)) as { draft: unknown };
          return openRouterTurn('fixture', () => Promise.resolve(Response.json({
            id: 'window-planner-' + host.brief.runId, model: 'openai/gpt-6.2-astra',
            usage: { prompt_tokens: 123, completion_tokens: 45, cost: 0.001 },
            choices: [{ message: { content: JSON.stringify(draft) } }],
          })))(role, prompt, signal);
        };
        if (!loopback) return () => Promise.reject(new PilotBlocked('fixture_planner_reserved'));
        return openRouterTurn(await readPilotOpenRouterKey(credentialFile, [
          fileURLToPath(new URL('../..', import.meta.url)), process.cwd(), config.dispatch!.repository,
        ]), (endpoint, init) => {
          if (endpoint !== openRouterEndpoint) throw new Error('unexpected_openrouter_endpoint');
          return fetch(loopback, init);
        });
      });
      const waiterClock = process.env.G5_TEST_WAITER_CLOCK;
      if (waiterClock) {
        const build = planning.planCandidate;
        let advanced = false;
        planning.planCandidate = async (context, request) => {
          try { return await build(context, request); }
          catch (error) {
            if (error instanceof Error && error.message === 'pilot_planning_in_progress'
                && 'retryAfterMs' in error && typeof error.retryAfterMs === 'number') {
              await appendFile(waiterClock, JSON.stringify({ retryAfterMs: error.retryAfterMs,
                now: Date.now(), monotonic: performance.now() }) + '\n', { mode: 0o600 });
              if (!advanced) {
                // Move this caller's clocks 36 seconds ahead. A wait capped at 35 seconds would now give up.
                advanced = true;
                const wall = Date.now.bind(Date);
                const monotonic = performance.now.bind(performance);
                Date.now = () => wall() + 36_000;
                performance.now = () => monotonic() + 36_000;
              }
            }
            throw error;
          }
        };
      }
      if (crash === 'author') {
        const build = planning.planCandidate;
        planning.planCandidate = async (context, request) => {
          const saved = await build(context, request);
          process.kill(process.pid, 'SIGKILL');
          return saved;
        };
      }
      if (crash === 'last-critic') {
        const verify = planning.beforePublish;
        assert.ok(verify);
        planning.beforePublish = async request => {
          await verify(request);
          process.kill(process.pid, 'SIGKILL');
        };
      }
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
