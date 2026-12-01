import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { egressArguments } from '../src/launcher/docker.ts';
import { CLAUDE_CLI, CODEX_CLI, NODE_BASE } from '../src/launcher/pins.ts';

const docker = process.env.V2_DOCKER ?? '/usr/local/bin/docker';
function run(args: string[], capture = false) {
  const result = spawnSync(docker, args, { stdio: ['inherit', capture ? 'pipe' : 'inherit', 'inherit'], encoding: 'utf8',
    env: { ...process.env, ...(process.env.V2_DOCKER_HOST ? { DOCKER_HOST: process.env.V2_DOCKER_HOST } : {}) } });
  if (result.status !== 0) throw new Error('reasoning_image_command_failed');
  return result.stdout?.trim() ?? '';
}
const [command, profile] = process.argv.slice(2);
if (command === 'proxy') {
  const image = process.env.V2_REAL_EGRESS_IMAGE;
  if (!image) throw new Error('missing_egress_image_pin');
  for (const provider of ['codex', 'claude'] as const) {
    run(egressArguments('gogo-v2-egress-' + provider, provider, image));
  }
} else if (!command || command === 'verify' || command === 'build') {
  const directory = command === 'build' ? mkdtempSync(join(tmpdir(), 'v2-image-pins-')) : null;
  try {
    const targets = profile === 'g5' ? ['egress', 'g5-agent'] : ['egress', 'agent'];    const images = targets.map(target => {
      const tag = `gogo-v2-${target}:v2-006`;
      const pin = `V2_EXPECTED_${target.toUpperCase().replaceAll('-', '_')}_DIGEST`;
      let id = process.env[pin];
      if (directory) {
        const iidFile = join(directory, target);
        run(['build', '--load', '--file', 'deploy/reasoning/Dockerfile', '--target', target, '--iidfile', iidFile,
          '--build-arg', `NODE_BASE=${NODE_BASE}`, '--build-arg', `CODEX_CLI=${CODEX_CLI}`, '--build-arg',
          `CLAUDE_CLI=${CLAUDE_CLI}`, '.']);
        id = readFileSync(iidFile, 'utf8').trim();
      }
      if (!id) throw new Error(`missing_reasoning_image_pin ${pin}`);
      if (!/^sha256:[0-9a-f]{64}$/.test(id)) throw new Error(`invalid_reasoning_image_id ${target}`);
      if (run(['image', 'inspect', '--format', '{{.Id}}', id], true) !== id) {
        throw new Error(`reasoning_image_digest_mismatch ${pin}`);
      }
      process.stdout.write(`${tag} ${id}\n`);
      return { tag, id };
    });
    if (!directory) {
      if (images[0]?.id === images[1]?.id) throw new Error('duplicate_reasoning_image_pins');
      for (const { id, tag } of images) run(['image', 'tag', id, tag]);
    }
  } finally {
    if (directory) rmSync(directory, { recursive: true, force: true });
  }
} else throw new Error('invalid_reasoning_image_command');
