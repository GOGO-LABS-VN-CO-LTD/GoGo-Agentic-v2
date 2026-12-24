import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmod, copyFile, mkdir, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import type { TestContext } from 'node:test';
import { test } from 'node:test';
import { getUpdates, TelegramRateLimited } from '../../src/telegram/get-updates.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';

// Issue #357: the Mac mini runs the Telegram poll service under launchd. A dead service comes back,
// the gate and the PostgreSQL lane still decide whether it polls, and the Owner reads one health line.
const launcher = 'deploy/g5/host/g5-telegram-once.sh';
const plistFile = new URL('../../deploy/g5/host/vn.gogo.g5.telegram.plist.example', import.meta.url);

function plistValue(plist: string, key: string) {
  return plist.match(new RegExp('<key>' + key + '</key>\\s*(<true/>|<false/>|<(string|integer)>([^<]*)</\\2>)', 'u'));
}

void test('Telegram LaunchDaemon restarts a dead poll service as gogo-runtime and starts it at boot', async () => {
  const plist = await readFile(plistFile, 'utf8');
  assert.equal(plistValue(plist, 'UserName')?.[3], 'gogo-runtime', 'the launcher only runs as gogo-runtime');
  assert.equal(plistValue(plist, 'KeepAlive')?.[1], '<true/>', 'launchd must relaunch a service that exited');
  assert.equal(plistValue(plist, 'RunAtLoad')?.[1], '<true/>', 'the service must come back after a host reboot');
  // A closed gate exits at once. The throttle keeps that exit from spinning.
  assert.equal(plistValue(plist, 'ThrottleInterval')?.[3], '30');
  const program = plist.match(/<key>ProgramArguments<\/key>\s*<array>\s*<string>([^<]+)<\/string>\s*<string>([^<]+)<\/string>\s*<\/array>/u);
  assert.deepEqual(program?.slice(1), ['/opt/gogo/releases/RELEASE/' + launcher, 'service']);
  const state = plistValue(plist, 'G5_TELEGRAM_STATE')?.[3];
  assert.equal(state, '/private/var/gogo/telegram/state.json', 'health state lives at a physical path outside the release');
});

type Run = { code: number | null; stdout: string; stderr: string };

// A release copy of the real launcher. `node` on PATH is a stand-in that replays scripted results,
// so the shell supervision runs unchanged without root, PostgreSQL or Telegram.
async function stage(t: TestContext, results: string[]) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg9-service-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, dirname(launcher)), { recursive: true });
  await copyFile(new URL('../../' + launcher, import.meta.url), join(root, launcher));
  await chmod(join(root, launcher), 0o755);
  await mkdir(join(root, 'bin'));
  const script = join(root, 'results');
  const calls = join(root, 'calls');
  await writeFile(script, results.map(row => row + '\n').join(''));
  await writeFile(calls, '');
  // Arguments: --experimental-strip-types --input-type=module - <release> <config>. The config path
  // carries the scripted results; the launcher clears the environment before it starts node.
  await writeFile(join(root, 'bin/node'), `#!/bin/sh
results=$5
if [ "\${6:-}" = gate ]; then
  if [ -f "$results.closed" ]; then
    printf '%s\\n' '{"status":"blocked","code":"telegram_gate_closed"}'
    exit 1
  fi
  exit 0
fi
printf 'call\\n' >> ${JSON.stringify(calls)}
row=$(head -n 1 "$results")
tail -n +2 "$results" > "$results.next" && mv "$results.next" "$results"
case "$row" in sleep) exec sleep 30 ;; esac
printf '%s\\n' "\${row#*|}"
exit "\${row%%|*}"
`, { mode: 0o755 });
  const state = join(root, 'state/state.json');
  await mkdir(dirname(state));
  const launch = (mode: string, env: Record<string, string> = {}) => {
    const child = spawn('./' + launcher, [mode], {
      cwd: root, stdio: ['ignore', 'pipe', 'pipe'], detached: true,
      env: { PATH: join(root, 'bin') + ':/usr/bin:/bin', G5_TELEGRAM_CONFIG: script, G5_TELEGRAM_STATE: state, ...env },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (data: string) => { stdout += data; });
    child.stderr.setEncoding('utf8').on('data', (data: string) => { stderr += data; });
    const done = new Promise<Run>((resolve, reject) => {
      child.once('error', reject);
      child.once('close', code => { resolve({ code, stdout, stderr }); });
    });
    t.after(() => {
      if (child.exitCode !== null || child.signalCode !== null || !child.pid) return;
      // macOS answers EPERM for a group whose members are already exiting.
      try { process.kill(-child.pid, 'SIGKILL'); } catch (error) {
        if (!['EPERM', 'ESRCH'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error;
      }
    });
    return { child, done };
  };
  const readState = () => readFile(state, 'utf8').then(text => text, (error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  });
  const callCount = async () => (await readFile(calls, 'utf8')).split('\n').filter(Boolean).length;
  return { root, state, launch, readState, callCount };
}

const completed = '0|{"status":"completed","offset":102,"dispositions":[]}';
const blocked = (code: string) => '1|{"status":"blocked","code":"' + code + '"}';
const busy = '75|{"status":"blocked","code":"telegram_poll_busy"}';
const rateLimited = (seconds: number) =>
  '1|{"status":"blocked","code":"telegram_poll_rate_limited","retryAfter":' + String(seconds) + '}';
const stateLine = new RegExp('^\\{"version":2,"status":"(polling|waiting|completed|blocked)","code":(null|"[a-z_]+"),'
  + '"exit":(null|\\d+),"at":(\\d+),"pid":(\\d+),"notBefore":(null|\\d+),"lastOk":(null|\\d+)\\}\\n$', 'u');
const now = () => Math.floor(Date.now() / 1000);

async function health(host: Awaited<ReturnType<typeof stage>>) {
  const { done } = host.launch('health');
  const run = await done;
  assert.equal(run.stderr, '');
  return { code: run.code, output: JSON.parse(run.stdout) as Record<string, unknown> };
}

async function until<T>(read: () => Promise<T | undefined>, what: string) {
  const deadline = Date.now() + 8_000;
  for (;;) {
    const value = await read();
    if (value !== undefined) return value;
    assert.ok(Date.now() < deadline, what);
    await new Promise(resolve => setTimeout(resolve, 25));
  }
}

async function stateFields(host: Awaited<ReturnType<typeof stage>>) {
  const state = await host.readState();
  assert.ok(state, 'the service wrote no health state');
  const fields = stateLine.exec(state);
  assert.ok(fields, 'health state is one fixed-format line: ' + state);
  return fields.slice(1);
}

void test('Telegram service records each poll result and stops with the blocking code for launchd to relaunch', async t => {
  const host = await stage(t, [completed, busy, completed, blocked('telegram_https_unresolved')]);
  const started = now();
  const service = host.launch('service');
  const run = await service.done;
  assert.equal(run.code, 1, 'an unresolved transport stops the process; launchd brings it back');
  assert.equal(run.stderr, '');
  assert.deepEqual(run.stdout.trim().split('\n').map(line => JSON.parse(line) as unknown), [
    { status: 'completed', offset: 102, dispositions: [] }, { status: 'blocked', code: 'telegram_poll_busy' },
    { status: 'completed', offset: 102, dispositions: [] }, { status: 'blocked', code: 'telegram_https_unresolved' },
  ]);
  assert.equal(await host.callCount(), 4);
  const [status, code, exit, at, pid, notBefore, lastOk] = await stateFields(host);
  assert.deepEqual([status, code, exit, pid, notBefore], ['blocked', '"telegram_https_unresolved"', '1', String(service.child.pid), 'null']);
  assert.ok(lastOk !== 'null' && Number(lastOk) >= started && Number(lastOk) <= Number(at));
  assert.ok(Number(at) >= started && Number(at) <= now() + 1);
  const read = await health(host);
  assert.equal(read.code, 1);
  assert.deepEqual([read.output.health, read.output.status, read.output.code, read.output.at],
    ['blocked', 'blocked', 'telegram_https_unresolved', Number(at)]);
  assert.ok(typeof read.output.ageSeconds === 'number' && read.output.ageSeconds <= 5);
});

// Astra F-06: a valid batch may run longer than any fixed bound; liveness is the recorded process.
void test('Telegram health reads a run in progress as ok however long it takes, and a dead run as stale', async t => {
  const host = await stage(t, [completed, 'sleep']);
  const service = host.launch('service');
  await until(async () => (await host.callCount()) === 2 ? true : undefined, 'the second run never started');
  const [status, code, exit, started, pid, , lastOk] = await stateFields(host);
  assert.deepEqual([status, code, exit, pid], ['polling', 'null', 'null', String(service.child.pid)]);
  // The completed first run stays visible while the next long poll is open.
  assert.ok(lastOk !== 'null' && Number(lastOk) <= Number(started));
  const ok = await health(host);
  assert.deepEqual([ok.code, ok.output.health, ok.output.status, ok.output.code, ok.output.lastOk], [0, 'ok', 'polling', null, Number(lastOk)]);
  // The same live run, ten minutes in.
  const old = now() - 600;
  await writeFile(host.state, `{"version":2,"status":"polling","code":null,"exit":null,"at":${String(old)},"pid":${String(service.child.pid)},"notBefore":null,"lastOk":null}\n`);
  const long = await health(host);
  assert.deepEqual([long.code, long.output.health, long.output.at], [0, 'ok', old]);
  assert.ok(Number(long.output.ageSeconds) >= 600);
  assert.ok(service.child.pid);
  process.kill(-service.child.pid, 'SIGKILL');
  await service.done;
  const dead = await health(host);
  assert.deepEqual([dead.code, dead.output.health], [1, 'stale']);
  const at = now();
  const completedLine = (pid: number) => `{"version":2,"status":"completed","code":null,"exit":0,"at":${String(at)},"pid":${String(pid)},"notBefore":null,"lastOk":${String(at)}}\n`;
  await writeFile(host.state, completedLine(process.pid));
  assert.equal((await health(host)).code, 0);
  await writeFile(host.state, completedLine(service.child.pid));
  const ready = await host.launch('wait-ready', { G5_TELEGRAM_SINCE: String(at - 1), G5_TELEGRAM_WAIT_SECONDS: '1' }).done;
  assert.deepEqual([(await health(host)).output.health, ready.code], ['stale', 1]);
});

// Astra F-05: Telegram's retry_after holds across relaunches; no Bot API call before it passes.
void test('Telegram service waits out a 429 retry_after longer than the launchd throttle, across a relaunch', async t => {
  const host = await stage(t, [rateLimited(864_000), completed]);
  const first = host.launch('service');
  const requested = now();
  const waiting = await until(async () => {
    const state = await host.readState();
    return state?.includes('"status":"waiting"') ? state : undefined;
  }, 'the service never recorded the Telegram wait');
  const [, code, exit, , pid, notBefore] = stateLine.exec(waiting)!.slice(1);
  assert.deepEqual([code, exit, pid], ['"telegram_poll_rate_limited"', 'null', String(first.child.pid)]);
  assert.ok(Number(notBefore) >= requested + 864_000 && Number(notBefore) <= now() + 864_001);
  const read = await health(host);
  assert.deepEqual([read.code, read.output.health, read.output.code], [1, 'rate_limited', 'telegram_poll_rate_limited']);
  assert.ok(first.child.pid);
  process.kill(-first.child.pid, 'SIGKILL');
  await first.done;

  // launchd relaunches the job 30 s later; the new process keeps the same deadline.
  const second = host.launch('service');
  await until(async () => (await host.readState())?.includes('"pid":' + String(second.child.pid) + ',') ? true : undefined,
    'the relaunched service never recorded its state');
  await new Promise(resolve => setTimeout(resolve, 5_500));
  assert.equal(await host.callCount(), 1, 'the relaunch called the Bot API before retry_after passed');
  const [status, , , , , kept] = await stateFields(host);
  assert.deepEqual([status, kept], ['waiting', notBefore]);
  assert.ok(second.child.pid);
  process.kill(-second.child.pid, 'SIGKILL');
  await second.done;
});

void test('Telegram supervisor observes gate closure during backoff and retains the deadline on reopen', async t => {
  const host = await stage(t, [rateLimited(900), completed]);
  const service = host.launch('service');
  const waiting = await until(async () => {
    const line = await host.readState();
    return line?.includes('"status":"waiting"') ? line : undefined;
  }, 'service never started backoff');
  const deadline = stateLine.exec(waiting)![6];
  const mark = now();
  await writeFile(join(host.root, 'results.closed'), '');
  const closed = await host.launch('wait-closed', { G5_TELEGRAM_SINCE: String(mark), G5_TELEGRAM_WAIT_SECONDS: '12' }).done;
  assert.equal(closed.code, 0, closed.stdout);
  assert.equal((await stateFields(host))[5], deadline);
  assert.ok(service.child.pid);
  process.kill(-service.child.pid, 'SIGKILL');
  await service.done;
  await rm(join(host.root, 'results.closed'));
  const reopened = host.launch('service');
  await until(async () => {
    const line = await host.readState();
    return line?.includes('"status":"waiting"') && line.includes('"pid":' + String(reopened.child.pid) + ',') ? true : undefined;
  }, 'reopen lost the backoff');
  assert.equal((await stateFields(host))[5], deadline);
  assert.equal(await host.callCount(), 1);
  assert.ok(reopened.child.pid);
  process.kill(-reopened.child.pid, 'SIGKILL');
  await reopened.done;
});

// Astra F-03/F-04: handover steps accept only a result newer than the Owner's own action.
void test('Telegram handover waits refuse a stale gate_closed and require a run completed after the gate opened', async t => {
  const host = await stage(t, []);
  const line = (status: string, code: string, exit: string, at: number, pid: number, lastOk: string) =>
    `{"version":2,"status":"${status}","code":${code},"exit":${exit},"at":${String(at)},"pid":${String(pid)},"notBefore":null,"lastOk":${lastOk}}\n`;
  const wait = (mode: string, since: number) => host.launch(mode, { G5_TELEGRAM_SINCE: String(since), G5_TELEGRAM_WAIT_SECONDS: '2' }).done;
  const lastLine = (run: Run) => JSON.parse(run.stdout.trim().split('\n').at(-1)!) as Record<string, unknown>;
  const closed = now();
  // A gate_closed line left from before the Owner closed the gate (e.g. before an earlier open).
  await writeFile(host.state, line('blocked', '"telegram_gate_closed"', '1', closed - 40, 1, 'null'));
  const stale = await wait('wait-closed', closed);
  assert.equal(stale.code, 1);
  assert.deepEqual(lastLine(stale), { status: 'blocked', code: 'telegram_host_wait_timeout' });
  await writeFile(host.state, line('blocked', '"telegram_gate_closed"', '1', closed, 1, 'null'));
  assert.equal((await wait('wait-closed', closed)).code, 1, 'same-second close belongs to either operation');
  const fresh = await wait('wait-closed', closed - 1);
  assert.deepEqual([fresh.code, lastLine(fresh).health, lastLine(fresh).at], [0, 'gate_closed', closed]);

  // Ready means a run completed after the gate opened, not only a run in progress.
  await writeFile(join(host.root, 'results'), 'sleep\n');
  const live = host.launch('service', { G5_TELEGRAM_STATE: join(host.root, 'other.json') });
  await until(async () => (await host.callCount()) === 1 ? true : undefined, 'the live service never started');
  const opened = now();
  assert.ok(live.child.pid);
  await writeFile(host.state, line('polling', 'null', 'null', opened, live.child.pid, String(opened - 5)));
  const early = await wait('wait-ready', opened);
  assert.deepEqual([early.code, lastLine(early)], [1, { status: 'blocked', code: 'telegram_host_wait_timeout' }]);
  await writeFile(host.state, line('polling', 'null', 'null', opened + 1, live.child.pid, String(opened + 1)));
  const ready = await wait('wait-ready', opened);
  assert.deepEqual([ready.code, lastLine(ready).health, lastLine(ready).lastOk], [0, 'ok', opened + 1]);
  const bad = await host.launch('wait-ready', { G5_TELEGRAM_SINCE: 'soon' }).done;
  assert.deepEqual([bad.code, bad.stdout], [1, '{"status":"blocked","code":"telegram_host_arguments"}\n']);
});

void test('Telegram health separates a closed gate and a lane that needs the Owner reset path', async t => {
  for (const [code, healthState, exit] of [
    ['telegram_gate_closed', 'gate_closed', 3],
    ['telegram_poll_conflict', 'owner_reset', 2],
    ['telegram_poll_unresolved', 'owner_reset', 2],
    ['telegram_poll_cursor_conflict', 'owner_reset', 2],
    ['telegram_host_binding_lost', 'blocked', 1],
  ] as const) {
    const host = await stage(t, [blocked(code)]);
    assert.equal((await host.launch('service').done).code, 1, code);
    const read = await health(host);
    assert.equal(read.code, exit, code);
    assert.equal(read.output.health, healthState, code);
    assert.equal(read.output.code, code);
  }
});

void test('Telegram health fails closed on a missing, stale or malformed state file', async t => {
  const host = await stage(t, []);
  assert.deepEqual(await health(host), { code: 1, output: { health: 'missing', status: null, code: null, ageSeconds: null, at: null, lastOk: null } });
  const old = now() - 600;
  await writeFile(host.state, `{"version":2,"status":"completed","code":null,"exit":0,"at":${String(old)},"pid":1,"notBefore":null,"lastOk":null}\n`);
  const stale = await health(host);
  assert.deepEqual([stale.code, stale.output.health, stale.output.at], [1, 'stale', old]);
  assert.ok(Number(stale.output.ageSeconds) >= 600);
  await writeFile(host.state, '{"version":2,"status":"completed","code":"x\\"y","exit":0,"at":1,"pid":1,"notBefore":null,"lastOk":null}\n');
  assert.deepEqual(await health(host), { code: 1, output: { health: 'malformed', status: null, code: null, ageSeconds: null, at: null, lastOk: null } });
  await writeFile(host.state, `{"version":2,"status":"polling","code":"telegram_gate_closed","exit":null,"at":${String(now())},"pid":1,"notBefore":null,"lastOk":null}\n`);
  assert.equal((await health(host)).output.health, 'malformed');
  const relative = await host.launch('health', { G5_TELEGRAM_STATE: 'state.json' }).done;
  assert.deepEqual([relative.code, relative.stdout], [1, '{"status":"blocked","code":"telegram_host_state"}\n']);
});

void test('Telegram service refuses a relative, directory or symlink state path before it runs the poll', async t => {
  const host = await stage(t, [completed]);
  const directory = join(host.root, 'state-dir');
  await mkdir(directory);
  const link = join(host.root, 'state-link');
  await symlink(host.state, link);
  for (const target of ['state.json', directory, link]) {
    const run = await host.launch('service', { G5_TELEGRAM_STATE: target }).done;
    assert.deepEqual([run.code, run.stdout, run.stderr], [1, '{"status":"blocked","code":"telegram_host_state"}\n', ''], target);
  }
  assert.equal(await host.callCount(), 0);
  assert.deepEqual(await readdir(directory), []);
});

void test('Telegram once keeps its single-result contract and writes no service state', async t => {
  const host = await stage(t, [busy]);
  const run = await host.launch('once').done;
  assert.deepEqual([run.code, run.stdout, run.stderr], [75, '{"status":"blocked","code":"telegram_poll_busy"}\n', '']);
  assert.equal(await host.readState(), undefined);
});

// Astra F-05: getUpdates keeps the retry_after Telegram sends with a 429.
void test('Telegram getUpdates returns retry_after from a 429 and nothing for other rejections', async () => {
  const answer = (status: number, body: unknown): TelegramBotTransport => () => Promise.resolve({ status, body });
  assert.deepEqual(await getUpdates(answer(429, {
    ok: false, error_code: 429, description: 'Too Many Requests: retry after 45', parameters: { retry_after: 45 },
  }), 7), { state: 'rejected', retryAfter: 45 });
  assert.deepEqual(await getUpdates(answer(400, { ok: false, error_code: 400, description: 'Bad Request' }), 7), { state: 'rejected' });
  assert.deepEqual(await getUpdates(answer(429, {
    ok: false, error_code: 429, description: 'Too Many Requests', parameters: { retry_after: 864_000 },
  }), 7), { state: 'rejected', retryAfter: 864_000 });
  const limited = new TelegramRateLimited(45);
  assert.deepEqual([limited.message, limited.retryAfter], ['telegram_poll_rate_limited', 45]);
});
