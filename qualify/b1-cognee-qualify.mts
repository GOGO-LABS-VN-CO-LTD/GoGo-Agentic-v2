// #576 B1 one-off qualification (Astra delta review, item 6). Never merged: lives only on tmp/b1-cognee-qualify.
// Boots the protected admission guest (no NIC, -snapshot, 30-minute cap) once through the PROTECTED a51506f8
// runGuestSlot, with the candidate's depth-one checkout as the pack input and a reviewer-fixed integration-cognee
// gate. Everything that decides the verdict (pack, boot, TAP parser, receipt check, image pin) is protected code.
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { runGuestSlot } from '../../protected/tools/ci-guest-like-vm.ts';
import type { Policy } from '../../protected/tools/trusted-admission/contract.ts';
import { downloadMaxTime, downloadTimeout, hostTimeout, requireGuestImage, systemHost } from '../../protected/tools/trusted-admission/gate.ts';
import { localImageHost } from '../../protected/tools/trusted-admission/guest-image/accept.ts';

const protectedSha = 'a51506f82e84ca10b261f6d35158968aecd543da';
const imageSha256 = 'de5278fbfe1cec186b701fd9fb8b8496a4abedc1a8be8ee51e148979719ed776';
// The reviewer-fixed gate: script, exact suite title and floor of the integration-cognee roster entry.
const gate: Policy['roster'][number] = {
  slot: 'integration-cognee', kind: 'tap', script: 'test:cognee:it',
  title: 'B1 F-05 Cognee oracle: native auth, SNI and registration on the real stack', minimum: 35,
};

const gitEnv = { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
const git = (cwd: string, args: string[]) => execFileSync('git', args, { cwd, env: gitEnv, encoding: 'utf8' }).trim();

function main(protectedPath: string, candidatePath: string, head: string) {
  if (!/^[0-9a-f]{40}$/.test(head)) throw new Error('Candidate head must be a full SHA');
  const trusted = realpathSync(resolve(protectedPath));
  const candidate = realpathSync(resolve(candidatePath));
  if (git(trusted, ['rev-parse', 'HEAD']) !== protectedSha) throw new Error('Protected checkout is not a51506f8');
  if (git(candidate, ['rev-parse', 'HEAD']) !== head) throw new Error('Candidate checkout SHA mismatch');
  const admission = join(trusted, 'tools/trusted-admission');
  const image = requireGuestImage(JSON.parse(readFileSync(join(admission, 'guest-image.json'), 'utf8')));
  if (image.sha256 !== imageSha256) throw new Error('Protected guest-image.json is not the de5278fb pin');
  const lock = JSON.parse(readFileSync(join(admission, 'guest-image/inputs.lock.json'), 'utf8')) as
    { images: { source: string; ref: string }[] };
  const nodeImage = lock.images.find(entry => entry.source === 'src/launcher/pins.ts NODE_BASE');
  if (!nodeImage) throw new Error('No pinned Node image in the protected lock');
  console.log(`candidate=${head} protected=${protectedSha} image_sha256=${image.sha256} gate=${gate.slot}/${gate.kind === 'tap' ? gate.minimum : 0}`);

  const work = mkdtempSync(join(realpathSync(tmpdir()), 'b1-cognee-qualify-'));
  try {
    // Same staging as the protected harness (ci-guest-like.ts stageCheckout): a fresh depth-one fetch of the head,
    // without the runner checkout's config or hooks, refusing symlinks, submodules and reserved paths.
    const source = join(work, 'source');
    mkdirSync(source, { mode: 0o755 });
    git(source, ['init', '--quiet', '--template=']);
    git(source, ['-c', 'protocol.file.allow=always', 'fetch', '--quiet', '--no-tags', '--depth=1', candidate, head]);
    git(source, ['checkout', '--quiet', '--detach', head]);
    const files = git(source, ['ls-files', '--stage', '-z']).split('\0');
    if (files.some(file => file && !/^100(?:644|755) /.test(file)) || git(source, ['ls-files', '--', 'dist', 'node_modules'])) {
      throw new Error('Candidate tracks a symlink, submodule or reserved mount path');
    }

    // Same download and digest check as the protected harness (ci-guest-like.ts prepareVmGuest).
    const getGuest = () => {
      try {
        if (process.env.GUEST_LIKE_KVM_READY !== 'true') throw new Error('KVM preparation did not complete');
        const filename = 'guest.qcow2';
        systemHost.run('curl', ['--fail', '--silent', '--show-error', '--proto', '=https', '--max-filesize', '4294967296',
          '--max-time', String(downloadMaxTime), '--output', filename, '--url', image.url], { cwd: work, timeout: downloadTimeout });
        const digest = systemHost.run('sha256sum', [filename], { cwd: work, timeout: hostTimeout }).toString().split(/\s/, 1)[0];
        if (digest !== image.sha256) throw new Error('Admission guest image digest mismatch');
        chmodSync(join(work, filename), 0o400);
        return { image, host: localImageHost(join(work, filename)) };
      } catch (error) {
        return { error };
      }
    };
    if (!runGuestSlot(gate, getGuest, source, head, nodeImage.ref)) process.exitCode = 1;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

const [protectedPath = '', candidatePath = '', head = ''] = process.argv.slice(2);
main(protectedPath, candidatePath, head);
