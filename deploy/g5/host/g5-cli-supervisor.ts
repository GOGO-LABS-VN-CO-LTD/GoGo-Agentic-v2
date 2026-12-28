import { lstat, mkdir, open, readdir, readFile, rename, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { Scope } from '../../../src/contracts/scope.ts';
import type { CritiqueObservationSealer } from '../../../src/planning/critique-observation-port.ts';
import type { ConnectionPool } from '../../../src/persistence/postgres.ts';
import { ClaimedCliDispatch, CliExitRecord } from '../../../src/persistence/telegram-planning-trusted.ts';
import type { CliJournal, CliSpawn, CliSupervisorEvent } from '../../../src/persistence/telegram-planning-trusted.ts';
import { cliSupervisorSocketPath } from '../../../src/reasoning/planner-ipc-wire.ts';
import { listenPlannerAdapter } from './g5-planner-adapter.ts';
import type { PlannerAdapterPin } from './g5-planner-adapter.ts';

// tgp1b-3c.md Q1: the launcher supervisor for claimed critic turns. A separate process under its own UID and DB role
// (`v2_planner_supervisor`), answering the worker over the planner adapter's mTLS wire on its own socket. Per request: the
// 0124 compare-and-set binds a fresh Claude session to the start, the launch commits, the Claude CLI is spawned once for
// that session, the accepted run's observation is sealed to the critique attester and its exit record (with that one
// envelope) is written here, then the envelope with the run's receipt (0133, supervisor-only) and the session's end are
// recorded bound to it, then the answer: status and IDs only. The worker's connection closing never cancels the run or the records. At start, before listening,
// every exit record is replayed and abandoned sessions are resolved (tgp1b-step3-review F-05).
// Owner/infra items, not set up here: the supervisor UID, socket directory and journal directory, its certificate and
// the worker's client certificate, the CLI subscription login under that UID, the `g5_planner_supervisor` login; the real
// spawn and its service unit are the production-entry step's (tgp1b-next2-brief.md step 6).
export async function startCliSupervisor(input: Readonly<{ pin: PlannerAdapterPin; pool: ConnectionPool; environmentId: string;
  launcherManifestId: string; spawn: CliSpawn; journalDirectory: string; scopes: readonly Scope[];
  // 0133: the critic observation sealer over the attester's pinned public key (tgp1b-sealbox-decision.md (a)).
  sealers: readonly CritiqueObservationSealer[]; report: (event: CliSupervisorEvent) => void }>) {
  if (input.scopes.length === 0) throw new Error('claimed_cli_supervisor_scopes_required');
  // I6d slice 3: no sealer (no admitted codec or no commissioned public key) keeps the service down before recovery or
  // listening: a critic session must never be spent on a run it cannot seal.
  if (input.sealers.length === 0) throw new Error('claimed_cli_supervisor_sealer_required');
  const dispatch = new ClaimedCliDispatch(input.pool, input.environmentId, input.launcherManifestId, input.spawn,
    await fileCliJournal(input.journalDirectory), input.sealers, undefined, input.report);
  await dispatch.recover(input.scopes);
  return await listenPlannerAdapter({ ...input.pin, path: input.pin.path ?? cliSupervisorSocketPath }, dispatch);
}

const recordName = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.json$/u;

// Exit records on the supervisor's own disk: one file per session, written atomically (temporary file, fsync, rename,
// directory fsync) before any database write, removed only after the session's end is recorded. A record holds no critic
// reply (CliExitRecord v3): only the binding, the sealed envelope with its settlement and the end digest.
// `beforeRename`: a test barrier only, with the fsynced temporary file in place.
export async function fileCliJournal(directoryPath: string,
  hooks: { beforeRename?: (temporary: string) => Promise<void> } = {}): Promise<CliJournal> {
  const directory = resolve(directoryPath);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const metadata = await lstat(directory);
  if (!metadata.isDirectory() || metadata.uid !== process.geteuid?.() || (metadata.mode & 0o7777) !== 0o700) {
    throw new Error('claimed_cli_journal_directory_invalid');
  }
  const syncDirectory = async () => {
    const handle = await open(directory, 'r');
    try { await handle.sync(); } finally { await handle.close(); }
  };
  const path = (sessionId: string) => {
    const name = `${sessionId}.json`;
    if (!recordName.test(name)) throw new Error('claimed_cli_session_invalid');
    return join(directory, name);
  };
  return {
    async write(record) {
      const value = CliExitRecord.parse(record);
      const target = path(value.sessionId);
      const temporary = `${target}.tmp`;
      const handle = await open(temporary, 'w', 0o600);
      try {
        await handle.writeFile(JSON.stringify(value));
        await handle.sync();
      } finally { await handle.close(); }
      await hooks.beforeRename?.(temporary);
      await rename(temporary, target);
      await syncDirectory();
    },
    async list() {
      const names = (await readdir(directory)).filter(name => recordName.test(name)).sort();
      const records: unknown[] = [];
      for (const name of names) {
        const text = await readFile(join(directory, name), 'utf8');
        try { records.push(JSON.parse(text)); } catch { records.push(text); }
      }
      return records;
    },
    async remove(sessionId) {
      await rm(path(sessionId), { force: true });
      await syncDirectory();
    },
  };
}
