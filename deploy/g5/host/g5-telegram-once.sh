#!/bin/sh
set +x
set -eu

blocked() {
  printf '{"status":"blocked","code":"%s"}\n' "$1"
  exit 1
}

mode=${1:-once}
case "$mode" in once|service|health|wait-closed|wait-ready) ;; *) blocked telegram_host_arguments ;; esac
[ "$#" -le 1 ] || blocked telegram_host_arguments

# The service keeps one public line at G5_TELEGRAM_STATE:
#   {"version":2,"status":S,"code":C,"exit":E,"at":T,"pid":P,"notBefore":N,"lastOk":L}
# S is polling (a run is in progress since T), waiting (Telegram asked to wait until N), completed
# or blocked (result of the run that ended at T). L is when process P last completed a run.
# No token, update, reply or path enters it.
state=${G5_TELEGRAM_STATE:-}
if [ "$mode" != once ] && { [ -n "$state" ] || [ "$mode" != service ]; }; then
  case "$state" in /*) ;; *) blocked telegram_host_state ;; esac
  # A directory or symlink target would swallow or redirect the rename.
  [ ! -d "$state" ] && [ ! -L "$state" ] || blocked telegram_host_state
fi

# Prints "status code exit at pid notBefore lastOk" for a well-formed line, nothing otherwise.
read_state() {
  [ -f "$state" ] && [ ! -L "$state" ] || return 0
  PATH=/usr/bin:/bin sed -nE '1s/^\{"version":2,"status":"(polling|waiting|completed|blocked)","code":(null|"[a-z_]+"),"exit":(null|[0-9]{1,3}),"at":(0|[1-9][0-9]{0,11}),"pid":([1-9][0-9]{0,9}),"notBefore":(null|0|[1-9][0-9]{0,15}),"lastOk":(null|0|[1-9][0-9]{0,11})\}$/\1 \2 \3 \4 \5 \6 \7/p' "$state" 2>/dev/null || true
}

# Run as gogo-runtime or root so the liveness probe can see the service process.
# Exit 0 ok, 1 blocked/rate_limited/stale/missing/malformed, 2 the lane needs the Owner reset path,
# 3 gate closed. "at" lets a caller require a result newer than its own action.
if [ "$mode" = health ]; then
  health_print() {
    printf '{"health":"%s","status":%s,"code":%s,"ageSeconds":%s,"at":%s,"lastOk":%s}\n' "$1" "$status" "$2" "$3" "$4" "$last_ok"
    exit "$5"
  }
  status=null last_ok=null
  [ -f "$state" ] || health_print missing null null null 1
  fields=$(read_state)
  [ -n "$fields" ] || health_print malformed null null null 1
  set -- $fields
  code=$2 exit=$3 at=$4 pid=$5 not_before=$6 last_ok=$7
  case "$1 $code $exit $not_before" in
    'polling null null null'|'completed null 0 null') ;;
    'waiting "telegram_poll_rate_limited" null '[0-9]*) ;;
    'blocked "telegram_gate_closed" 1 '[0-9]*) ;;
    'blocked "'*'" '[0-9]*' null') ;;
    *) last_ok=null; health_print malformed null null null 1 ;;
  esac
  status=\"$1\"
  age=$(( $(/bin/date -u +%s) - at ))
  case "$1" in
    polling|waiting)
      # A run or a Telegram-imposed wait has no fixed length; liveness is the recorded process.
      kill -0 "$pid" 2>/dev/null || health_print stale "$code" "$age" "$at" 1
      [ "$1" = polling ] && health_print ok null "$age" "$at" 0
      health_print rate_limited "$code" "$age" "$at" 1 ;;
  esac
  # A finished run is followed at once by the next run, or by a relaunch within 30 s.
  [ "$age" -ge 0 ] && [ "$age" -le 120 ] || health_print stale "$code" "$age" "$at" 1
  case "$code" in
    null)
      kill -0 "$pid" 2>/dev/null || health_print stale null "$age" "$at" 1
      health_print ok null "$age" "$at" 0 ;;
    '"telegram_gate_closed"') health_print gate_closed "$code" "$age" "$at" 3 ;;
    '"telegram_poll_conflict"'|'"telegram_poll_unresolved"'|'"telegram_poll_cursor_conflict"')
      health_print owner_reset "$code" "$age" "$at" 2 ;;
    *) health_print blocked "$code" "$age" "$at" 1 ;;
  esac
fi

# Handover waits for a result newer than the Owner's own action (epoch G5_TELEGRAM_SINCE):
#   wait-closed  a gate_closed result that ended after SINCE (the previous run has exited);
#   wait-ready   a live service whose last completed run ended after SINCE.
# Exit 0 with the health line, or telegram_host_wait_timeout after G5_TELEGRAM_WAIT_SECONDS (180).
if [ "$mode" = wait-closed ] || [ "$mode" = wait-ready ]; then
  since=${G5_TELEGRAM_SINCE:-} limit=${G5_TELEGRAM_WAIT_SECONDS:-180}
  case "$since" in ''|*[!0-9]*) blocked telegram_host_arguments ;; esac
  case "$limit" in ''|*[!0-9]*|0*) blocked telegram_host_arguments ;; esac
  [ "${#since}" -le 12 ] && [ "$limit" -le 600 ] || blocked telegram_host_arguments
  if [ "$mode" = wait-closed ]; then want=3 field=at; else want=0 field=lastOk; fi
  deadline=$(( $(/bin/date -u +%s) + limit ))
  while :; do
    rc=0
    out=$(G5_TELEGRAM_STATE="$state" "$0" health) || rc=$?
    value=${out##*\"$field\":}
    value=${value%%[,\}]*}
    case "$value" in ''|*[!0-9]*) value= ;; esac
    if [ "$rc" -eq "$want" ] && [ -n "$value" ] && [ "$value" -gt "$since" ]; then
      printf '%s\n' "$out"
      exit 0
    fi
    if [ "$(/bin/date -u +%s)" -ge "$deadline" ]; then
      printf '%s\n' "$out"
      blocked telegram_host_wait_timeout
    fi
    /bin/sleep 1
  done
fi

release=$(CDPATH= cd -P -- "$(dirname -- "$0")/../../.." 2>/dev/null && pwd -P) || blocked telegram_release_root
[ "$(pwd -P)" = "$release" ] && [ ! -L "$0" ] || blocked telegram_release_root
node=$(command -v node) || blocked telegram_host_node
case "$node" in /*) ;; *) blocked telegram_host_node ;; esac

run_once() {
  # Keep Node diagnostics and inherited debug/preload settings out of the service.
  /usr/bin/env -i PATH=/usr/bin:/bin "$node" --experimental-strip-types --input-type=module - "$release" "${G5_TELEGRAM_CONFIG:-}" "${1:-once}" 2>/dev/null <<'JS'
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { access, lstat, open, realpath } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { dirname, resolve } from 'node:path';
import { userInfo } from 'node:os';
import { pathToFileURL } from 'node:url';

const [, , release, configFile, action] = process.argv;
const refuse = code => { throw new Error(code); };
async function protectedPath(path, directory = false) {
  if (!path.startsWith('/') || resolve(path) !== path || await realpath(path) !== path) return false;
  for (let current = path; ; current = dirname(current)) {
    const stat = await lstat(current);
    if (stat.uid !== 0 || (stat.mode & 0o022) !== 0
        || (current === path && !directory ? !stat.isFile() || stat.nlink !== 1 : !stat.isDirectory())) return false;
    const writable = await access(current, constants.W_OK).then(() => true, error => {
      if (error.code === 'EACCES' || error.code === 'EPERM' || error.code === 'EROFS') return false;
      throw error;
    });
    if (writable) return false;
    if (current === dirname(current)) return true;
  }
}
async function protectedFile(path, limit, code) {
  if (!await protectedPath(path).catch(() => false)) refuse(code);
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await fd.stat();
    const bytes = Buffer.alloc(limit + 1);
    const { bytesRead } = await fd.read(bytes, 0, bytes.length, 0);
    const current = await lstat(path);
    if (bytesRead !== stat.size || bytesRead > limit || current.dev !== stat.dev || current.ino !== stat.ino) refuse(code);
    return bytes.subarray(0, bytesRead);
  } finally { await fd.close(); }
}

try {
  if (!process.getuid?.() || userInfo().username !== 'gogo-runtime') refuse('telegram_host_user');
  if (!await protectedPath(release, true)) refuse('telegram_release_root');
  const config = JSON.parse(await protectedFile(configFile, 256 * 1024, 'telegram_host_config'));
  const preload = release + '/dist/production/src/entry/g5-telegram-preload.js';
  const bytes = await protectedFile(preload, 64 * 1024, 'telegram_preload_pin');
  if (createHash('sha256').update(bytes).digest('hex') !== config.preloadSha256) refuse('telegram_preload_pin');
  const entry = release + '/dist/production/src/entry/telegram.js';
  const https = release + '/deploy/g5/host/g5-telegram-https.ts';
  if (!await protectedPath(entry).catch(() => false) || !await protectedPath(https).catch(() => false)) {
    refuse('telegram_release_dependency');
  }
  const preloadUrl = pathToFileURL(preload).href;
  // Give Node the exact bytes covered by the pin, with the original URL for relative imports.
  const hooks = registerHooks({
    load(url, context, nextLoad) {
      return url === preloadUrl ? { format: 'module', source: bytes, shortCircuit: true } : nextLoad(url, context);
    },
  });
  const preloadModule = await import(preloadUrl).finally(() => hooks.deregister());
  if (action === 'gate') {
    await preloadModule.checkG5TelegramGate(config, release);
  } else {
    const { runTelegramCli } = await import(pathToFileURL(entry).href);
    const { telegramHttps } = await import(pathToFileURL(https).href);
    await preloadModule.preloadG5TelegramOnce(config, release, telegramHttps);
    process.exitCode = await runTelegramCli(['once']);
  }
} catch (error) {
  const publicCodes = [
    'telegram_host_user', 'telegram_release_root', 'telegram_host_config', 'telegram_preload_pin', 'telegram_release_dependency',
    'telegram_gate_closed', 'telegram_token_custody', 'telegram_bot_identity', 'telegram_host_custody',
    'telegram_app_login_required',
  ];
  const code = publicCodes.includes(error?.message) ? error.message : 'telegram_host_failed';
  process.stdout.write(JSON.stringify({ status: 'blocked', code }) + '\n');
  process.exitCode = 1;
}
JS
}

if [ "$mode" = once ]; then
  result=0
  run_once || result=$?
  exit "$result"
fi

# launchd relaunches the service after any exit (KeepAlive). A closed gate, a lost binding or a
# pin mismatch refuses again before getUpdates, and a 409 or open request leaves the lane for
# the Owner reset path, so a relaunch never resumes polling on its own.
record() {
  [ -n "$state" ] || return 0
  [ ! -d "$state" ] && [ ! -L "$state" ] || blocked telegram_host_state
  next="$state.next.$$"
  (umask 022; set -C; printf '{"version":2,"status":"%s","code":%s,"exit":%s,"at":%s,"pid":%s,"notBefore":%s,"lastOk":%s}\n' \
    "$1" "$2" "$3" "${5:-$(/bin/date -u +%s)}" "$$" "$4" "$last_ok" > "$next") 2>/dev/null && /bin/mv -f "$next" "$state" 2>/dev/null \
    || { /bin/rm -f "$next"; blocked telegram_host_state; }
}

# Telegram's retry_after outlives this process: wait it out before any Bot API call.
wait_until() {
  record waiting '"telegram_poll_rate_limited"' null "$1"
  while [ "$1" -gt "$(/bin/date -u +%s)" ]; do
    observed=$(/bin/date -u +%s)
    if probe=$(run_once gate); then
      record waiting '"telegram_poll_rate_limited"' null "$1" "$observed"
    elif [ "$probe" = '{"status":"blocked","code":"telegram_gate_closed"}' ]; then
      record blocked '"telegram_gate_closed"' 1 "$1" "$observed"
    else
      # Keep the deadline on disk for launchd if the trusted probe itself failed.
      printf '%s\n' "$probe"
      exit 1
    fi
    remaining=$(( $1 - $(/bin/date -u +%s) ))
    [ "$remaining" -le 5 ] || remaining=5
    [ "$remaining" -le 0 ] || /bin/sleep "$remaining"
  done
}
last_ok=null
fields=$(read_state)
if [ -n "$fields" ]; then
  set -- $fields
  case "$1 $6" in
    'waiting '[0-9]*|'blocked '[0-9]*)
      [ "$6" -le "$(/bin/date -u +%s)" ] || wait_until "$6" ;;
  esac
fi

busy=0
while :; do
  result=0
  record polling null null null
  output=$(run_once) || result=$?
  [ -z "$output" ] || printf '%s\n' "$output"
  code=null retry=
  if [ "$result" -ne 0 ]; then
    case "$output" in
      '{"status":"blocked","code":"telegram_poll_rate_limited","retryAfter":'*'}')
        code=telegram_poll_rate_limited
        retry=${output#*'"retryAfter":'}
        retry=${retry%'}'}
        ;;
      '{"status":"blocked","code":"'*'"}')
        code=${output#*'"code":"'}
        code=${code%'"}'}
        ;;
      *) code=telegram_host_failed ;;
    esac
    case "$code" in ''|*[!a-z_]*) code=telegram_host_failed ;; esac
    case "$retry" in ''|*[!0-9]*|0*) retry= ;; esac
  fi
  if [ -n "$retry" ]; then
    wait_until $(( $(/bin/date -u +%s) + retry ))
    continue
  fi
  if [ "$result" -eq 0 ]; then
    finished=$(/bin/date -u +%s)
    last_ok=$finished
    record completed null 0 null "$finished"
  else record blocked "\"$code\"" "$result" null; fi
  case "$result" in
    0) busy=0 ;;
    75)
      busy=$((busy + 1))
      [ "$busy" -le 3 ] || blocked telegram_host_busy_limit
      /bin/sleep "$busy"
      ;;
    *) exit "$result" ;;
  esac
done
