import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { once } from 'node:events';
import { text } from 'node:stream/consumers';
import { createConnection } from 'node:net';
import { bridge, BRIDGE_PORT } from '../../src/launcher/egress.ts';

if (process.argv.includes('--hold')) {
  process.on('SIGTERM', () => {});
  await writeFile('/scratch/term-ready', 'ready', { flag: 'wx' });
  setInterval(() => {}, 1000);
} else {
  const input = await text(process.stdin);
  const parsed: unknown = input.startsWith('{') ? JSON.parse(input) : null;
  const evidence = parsed && typeof parsed === 'object' && 'evidence' in parsed && Array.isArray(parsed.evidence)
    ? parsed.evidence as unknown[] : [];
  const first = evidence[0];
  const tenant = first && typeof first === 'object' && 'text' in first && typeof first.text === 'string' ? first.text : input;
  assert.equal(await readFile('/repo/proof.txt', 'utf8'), tenant);
  if (tenant === 'product-b') await assert.rejects(readFile('/repo/gogo-only.txt'));
  assert.equal(await readFile('/provider-auth', 'utf8'), '{"fixture":true}');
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
      console.log(JSON.stringify({ type: 'item.completed', item: { type: 'agent_message', text: JSON.stringify({
        kind: 'proposal', summary: 'Stub proposal', citations: [first.ref],
        claims: [{ kind: 'verified_fact', citation: first.ref, statement: tenant, start: 0, end: Buffer.byteLength(tenant) }],
      }) } }));
      console.log(JSON.stringify({ type: 'turn.completed', model, request_id: 'docker-stub-receipt',
        usage: { input_tokens: 12, output_tokens: 3 } }));
    } else console.log('stub-complete');
  } finally { server.close(); }
}
