import type { ConnectionPool } from '../../../src/persistence/postgres.ts';
import { ClaimedCliDispatch } from '../../../src/persistence/telegram-planning-trusted.ts';
import type { CliSpawn } from '../../../src/persistence/telegram-planning-trusted.ts';
import { cliSupervisorSocketPath } from '../../../src/reasoning/planner-ipc-wire.ts';
import { listenPlannerAdapter } from './g5-planner-adapter.ts';
import type { PlannerAdapterPin } from './g5-planner-adapter.ts';

// tgp1b-3c.md Q1: the launcher supervisor for claimed critic turns. A separate process under its own UID and DB role
// (`v2_planner_supervisor`), answering the worker over the planner adapter's mTLS wire on its own socket. Per request: the
// 0124 compare-and-set binds a fresh session to the start, the Claude CLI is spawned once for that session, the run's
// receipt and the session's end are recorded bound to it, then the answer. The worker's connection closing never cancels
// the run or the records. The supervisor holds the Claude CLI subscription credential; the worker never does.
// Owner/infra items, not set up here: the supervisor UID and socket directory, its certificate and the worker's client
// certificate, the CLI subscription login under that UID, the `g5_planner_supervisor` login; its service unit is the
// production-entry step's (tgp1b-next2-brief.md step 6).
export async function startCliSupervisor(input: Readonly<{ pin: PlannerAdapterPin; pool: ConnectionPool; environmentId: string;
  launcherManifestId: string; spawn: CliSpawn }>) {
  return await listenPlannerAdapter({ ...input.pin, path: input.pin.path ?? cliSupervisorSocketPath },
    new ClaimedCliDispatch(input.pool, input.environmentId, input.launcherManifestId, input.spawn));
}
