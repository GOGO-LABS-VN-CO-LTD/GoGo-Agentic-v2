#!/bin/sh
set +x
set -eu

blocked() {
  printf '{"status":"blocked","code":"%s"}\n' "$1"
  exit 1
}

mode=${1:-once}
case "$mode" in once|service) ;; *) blocked telegram_host_arguments ;; esac
[ "$#" -le 1 ] || blocked telegram_host_arguments
release=$(CDPATH= cd -P -- "$(dirname -- "$0")/../../.." 2>/dev/null && pwd -P) || blocked telegram_release_root
[ "$(pwd -P)" = "$release" ] && [ ! -L "$0" ] || blocked telegram_release_root
node=$(command -v node) || blocked telegram_host_node
case "$node" in /*) ;; *) blocked telegram_host_node ;; esac

run_once() {
  # Keep Node diagnostics and inherited debug/preload settings out of the service.
  /usr/bin/env -i PATH=/usr/bin:/bin "$node" --experimental-strip-types --input-type=module - "$release" "${G5_TELEGRAM_CONFIG:-}" 2>/dev/null <<'JS'
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { access, lstat, open, realpath } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { dirname, resolve } from 'node:path';
import { userInfo } from 'node:os';
import { pathToFileURL } from 'node:url';

const [, , release, configFile] = process.argv;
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
  const { preloadG5TelegramOnce } = await import(preloadUrl).finally(() => hooks.deregister());
  const { runTelegramCli } = await import(pathToFileURL(entry).href);
  const { telegramHttps } = await import(pathToFileURL(https).href);
  await preloadG5TelegramOnce(config, release, telegramHttps);
  process.exitCode = await runTelegramCli(['once']);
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

busy=0
while :; do
  result=0
  run_once || result=$?
  if [ "$mode" = once ]; then exit "$result"; fi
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
