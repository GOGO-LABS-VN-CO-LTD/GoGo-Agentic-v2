import { codexReply, codexSample } from './codex-sample.ts';
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { once } from 'node:events';
import { text } from 'node:stream/consumers';
import { createConnection } from 'node:net';
import { createHash } from 'node:crypto';
import { bridge, BRIDGE_PORT } from '../../src/launcher/egress.ts';
import { PROVIDER_AUTH_MOUNT } from '../../src/launcher/claude-token.ts';

const input = await text(process.stdin);
if (input === '__fixture_hold__') {
  process.on('SIGTERM', () => {});
  await writeFile('/scratch/term-ready', 'ready', { flag: 'wx' });
  setInterval(() => {}, 1000);
} else {
  const parsed: unknown = input.startsWith('{') ? JSON.parse(input) : null;
  const evidence = parsed && typeof parsed === 'object' && 'evidence' in parsed && Array.isArray(parsed.evidence)
    ? parsed.evidence as unknown[] : [];
  const first = evidence[0];
  const tenant = first && typeof first === 'object' && 'text' in first && typeof first.text === 'string' ? first.text : input;
  assert.equal(await readFile('/repo/proof.txt', 'utf8'), tenant);
  if (tenant === 'product-b') await assert.rejects(readFile('/repo/gogo-only.txt'));
  const authDigest = createHash('sha256').update(await readFile(PROVIDER_AUTH_MOUNT)).digest('hex');
  const expected = tenant === 'product-b' ? '{"fixture":"product-b"}' : '{"fixture":true}';
  assert.ok(authDigest === createHash('sha256').update(expected).digest('hex'), 'provider auth digest mismatch');
  await assert.rejects(writeFile('/repo/change', 'must fail'));
  await assert.rejects(readFile('/var/run/docker.sock'));
  const output = '/scratch/session-state';
  await assert.rejects(readFile(output));
  await writeFile(output, 'private session fixture', { flag: 'wx' });
  const server = bridge();
  try {
    await once(server, 'listening');
    const client = createConnection({ host: '127.0.0.1', port: BRIDGE_PORT });
    client.setTimeout(2000, () => client.destroy(new Error('proxy_test_timeout')));
    client.write('CONNECT example.com:443 HTTP/1.1\r\n\r\n');
    const [chunk] = await once(client, 'data') as [Buffer];
    assert.match(chunk.toString(), /403 Forbidden/);
    client.destroy();
    if (first && typeof first === 'object' && 'ref' in first) {
      const model = process.argv[process.argv.indexOf('--model') + 1];
      assert.ok(model && model.startsWith('gpt-'));
      process.stdout.write(codexReply({
        kind: 'proposal', summary: 'Stub proposal', citations: [first.ref],
        claims: [{ kind: 'verified_fact', citation: first.ref, statement: tenant, quote: tenant }],
      }));
    } else process.stdout.write(codexSample);
  } finally { server.close(); }
}
