import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { G5_COLIMA_WORKTREE_OWNER } from '../../../src/launcher/pins.ts';

const [directory, ...extra] = process.argv.slice(2);
if (!directory || extra.length) throw new Error('Usage: g5-stage-prep-worktree-write.ts KIT_STAGING');
const staging = resolve(directory);
const helper = 'g5-probe-worktree-write.sh';

function insertBefore(source: string, anchor: string, addition: string) {
  const updated = addition + anchor;
  if (source.split(updated).length === 2 && source.split(anchor).length === 2) return source;
  if (source.split(anchor).length !== 2 || source.includes(addition)) throw new Error('Unrecognized G5 prep kit');
  return source.replace(anchor, () => updated);
}

const host = join(staging, 'g5-prep-host.sh');
const runner = join(staging, 'g5-run-pilot-prep.sh');
const hostScript = insertBefore(readFileSync(host, 'utf8'), '\ncanary-launch)\n', [
  '\nworkspace-write)',
  '  [[ $(id -u) == 0 ]] || die "Cần admin"',
  '  closed',
  '  sandbox=$(rtdo jq -er .dispatch.repository "$cfg/pilot.json")',
  '  worktree_root=$(rtdo jq -er .dispatch.worktreeRoot "$cfg/pilot.json")',
  '  exec /bin/bash "$kit/g5-probe-worktree-write.sh" "$sha" "$1" "$2" "$sandbox" "$worktree_root" "$3"',
  '  ;;',
].join('\n'));
let runnerScript = readFileSync(runner, 'utf8');
runnerScript = insertBefore(runnerScript, 'g5-prep-db.mjs "${pilot_runners[@]}")', helper + ' ');
runnerScript = insertBefore(runnerScript, 'stage "Credential provider · nhập ẩn qua TTY"\n',
  'record workspace-write host workspace-write "$daemon" "$workload" "$base"\n');

const { uid, gid } = G5_COLIMA_WORKTREE_OWNER;
const probe = readFileSync(new URL(helper, import.meta.url), 'utf8');
const identityToken = '@G5_COLIMA_WORKTREE_OWNER@';
if (probe.split(identityToken).length !== 2) throw new Error('Unrecognized G5 worktree probe template');
writeFileSync(join(staging, helper), probe.replace(identityToken, `${uid}:${gid}`));
chmodSync(join(staging, helper), 0o755);
writeFileSync(host, hostScript);
writeFileSync(runner, runnerScript);
