import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { dockerClient, DockerLauncher, egressArguments } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { NODE_BASE } from '../../src/launcher/pins.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { loadGraph } from '../../src/reasoning/graph.ts';
import { gogo, productB } from '../contracts/fixtures.ts';

void test('LangGraph and Docker launcher isolation, fairness and quarantine', { timeout: 240_000 }, async t => {
  const graph = await loadGraph();
  let count = 0;
  const outcome = await graph(() => {
    ++count;
    return Promise.resolve({ kind: 'wait', code: 'fixture', scratch: { corrections: 0, objection: null, preceding: null } });
  }, t.signal);
  assert.equal(count, 1);
  assert.equal(outcome.kind, 'wait');

  const docker = dockerClient(process.env.V2_DOCKER ?? '/usr/bin/docker', process.env.V2_DOCKER_HOST ?? 'unix:///var/run/docker.sock');
  const run = async (args: string[], timeout?: number) => {
    const result = await docker(args, timeout === undefined ? undefined : { timeout });
    assert.equal(result.code, 0, `Docker command failed: ${args.slice(0, 3).join(' ')}`);
    return result.output.trim();
  };
  const suffix = randomUUID().slice(0, 12);
  const prefix = 'v2-egress-' + suffix;
  const sidecar = prefix + '-codex';
  const tags = { egress: 'v2-it-egress:' + suffix, stub: 'v2-it-stub:' + suffix };
  const host = await realpath(await mkdtemp(join(tmpdir(), 'v2-docker-it-')));
  const active = new Set<string>();
  const slotFile = join(host, 'slots.sqlite');
  let slots = new ProviderSlots(slotFile);
  t.after(async () => {
    slots.close();
    for (const name of active) await docker(['container', 'rm', '--force', name]);
    await docker(['volume', 'rm', sidecar]);
    await docker(['image', 'rm', tags.stub, tags.egress]);
    await rm(host, { recursive: true, force: true });
  });
  const images = new Map<string, string>();
  for (const [target, tag] of Object.entries(tags)) {
    await run(['build', '-f', 'deploy/reasoning/Dockerfile', '--build-arg', `NODE_BASE=${NODE_BASE}`,
      '--target', target, '-t', tag, '.'], 120_000);
    images.set(target, await run(['image', 'inspect', '--format', '{{.Id}}', tag]));
  }
  const image = images.get('stub') ?? assert.fail('stub image missing');
  const egressImage = images.get('egress') ?? assert.fail('egress image missing');
  active.add(sidecar);
  await run(egressArguments(sidecar, 'codex', egressImage));
  for (let i = 0; i < 40; ++i) {
    const readiness = await docker(['exec', sidecar, 'node', '--experimental-strip-types', '/opt/agent/container-entry.ts', 'probe']);
    if (readiness.code === 0) break;
    await setTimeout(100, undefined, { signal: t.signal });
  }
  await mkdir(join(host, '.codex'));
  await writeFile(join(host, '.codex/auth.json'), '{"fixture":true}', { mode: 0o600 });
  const tree = join(host, 'tree');
  await mkdir(tree);
  await writeFile(join(tree, 'proof.txt'), 'gogo');
  await writeFile(join(tree, 'gogo-only.txt'), 'gogo fixture');
  const otherTree = join(host, 'other-tree');
  await mkdir(otherTree);
  await writeFile(join(otherTree, 'proof.txt'), 'product-b');
  const daemonId = await run(['info', '--format', '{{.ID}}']);
  const conf = { image, egressImage, operatorHome: host, daemonId, egressPrefix: prefix };
  const launcher = new DockerLauncher(docker, conf);
  const a = canonicalDigest(gogo);
  const b = canonicalDigest(productB);
  const first = slots.claim('codex', a, 'gogo-1', randomUUID());
  assert.ok(first);
  assert.equal(slots.claim('codex', a, 'gogo-2', randomUUID()), null);
  assert.equal(slots.claim('codex', b, 'b-1', randomUUID()), null);
  slots.close();
  slots = new ProviderSlots(slotFile);
  assert.equal(slots.read('codex')?.nonce, first.nonce);
  const token = { leaseId: 'fixture-lease', leaseEpoch: 1, attemptId: 'fixture-attempt' };
  const launch = await launcher.prepare(first, 'investigator', tree, 'gogo');
  active.add('v2-node-' + first.nonce);
  assert.match((await launch.start(token, t.signal)).output, /stub-complete/);
  assert.equal(await launch.cleanup(), true);
  assert.equal(await run(['ps', '-aq', '--filter', `label=gogo.v2.turn=${first.nonce}`]), '');
  slots.release(first);
  assert.equal(slots.claim('codex', a, 'gogo-2', randomUUID()), null);
  const second = slots.claim('codex', b, 'b-1', randomUUID());
  assert.ok(second);
  const isolated = await launcher.prepare(second, 'investigator', otherTree, 'product-b');
  active.add('v2-node-' + second.nonce);
  assert.match((await isolated.start(token, t.signal)).output, /stub-complete/);
  slots.release(second);

  const third = slots.claim('codex', a, 'gogo-2', randomUUID());
  assert.ok(third);
  const stalledClient: DockerClient = (args, options) =>
    docker(args[0] === 'run' ? [...args, '--hold'] : args, options);
  const stalled = await new DockerLauncher(stalledClient, conf).prepare(third, 'investigator', tree, '');
  const cancel = new AbortController();
  const name = 'v2-node-' + third.nonce;
  active.add(name);
  const response = stalled.start(token, cancel.signal);
  const rejection = assert.rejects(response, /docker_client_lost/);
  try {
    for (let i = 0; i < 60; ++i) {
      const status = await docker(['exec', name, 'test', '-f', '/scratch/term-ready']);
      if (status.code === 0) break;
      await setTimeout(50, undefined, { signal: t.signal });
    }
    assert.equal(await run(['inspect', '--format', '{{.State.Running}}', name]), 'true');
    await run(['exec', name, 'test', '-f', '/scratch/term-ready']);
    await run(['kill', '--signal', 'TERM', name]);
    await setTimeout(250, undefined, { signal: t.signal });
    assert.equal(await run(['inspect', '--format', '{{.State.Running}}', name]), 'true');
  } finally { cancel.abort(); }
  await rejection;
  assert.equal(await stalled.cleanup(), false);
  slots.quarantine(third);
  assert.equal(slots.claim('codex', b, 'b-2', randomUUID()), null);
  const id = await run(['inspect', '--format', '{{.Id}}', name]);
  assert.match(id, /^[a-f0-9]{64}$/);
  await run(['container', 'rm', '--force', id]);
  assert.equal(await run(['ps', '-aq', '--no-trunc', '--filter', `id=${id}`]), '');
  slots.release(third);
  assert.ok(slots.claim('codex', b, 'b-2', randomUUID()));
});
