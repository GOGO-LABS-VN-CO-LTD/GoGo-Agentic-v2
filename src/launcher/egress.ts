import { lookup } from 'node:dns/promises';
import { chmodSync, rmSync } from 'node:fs';
import { BlockList, createConnection, createServer } from 'node:net';
import type { Socket } from 'node:net';
import { PROVIDER_HOSTS } from './pins.ts';
import type { Provider } from './pins.ts';

export const PROXY_SOCKET = '/run/egress/proxy.sock';
export const BRIDGE_PORT = 18777;
const FORBIDDEN = new BlockList();
for (const [address, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3],
] as const) FORBIDDEN.addSubnet(address, bits);

export function allowedAuthority(line: string, provider: Provider) {
  const host = /^CONNECT ([a-z0-9.-]+):443 HTTP\/1\.[01]$/.exec(line)?.[1];
  return host && PROVIDER_HOSTS[provider].some(domain => domain === host) ? host : null;
}

export async function providerAddress(host: string) {
  const addresses = await lookup(host, { all: true, family: 4 });
  if (!addresses[0] || addresses.some(({ address }) => FORBIDDEN.check(address))) throw new Error('unsafe_egress_address');
  return addresses[0].address;
}

function readUntil(socket: Socket, max: number, complete: (data: Buffer) => boolean): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let data = Buffer.alloc(0);
    const stop = () => {
      socket.off('data', read);
      socket.off('close', closed);
    };
    const closed = () => { stop(); reject(new Error('egress_closed')); };
    const read = (chunk: Buffer) => {
      if (chunk.length + data.length > max) {
        closed();
        return;
      }
      data = Buffer.concat([data, chunk]);
      if (complete(data)) {
        socket.pause();
        stop();
        resolve(data);
      }
    };
    socket.once('close', closed);
    socket.on('data', read);
    socket.resume();
  });
}

// Require a single complete ClientHello with the same cleartext SNI as CONNECT.
// ECH and ambiguous/fragmented greetings are denied before upstream bytes flow.
export function matchesClientHello(packet: Buffer, host: string) {
  try {
    const end = 5 + packet.readUInt16BE(3);
    if (packet[0] !== 22 || packet[1] !== 3 || packet[5] !== 1 || end > packet.length
        || 9 + packet.readUIntBE(6, 3) !== end) return false;
    let p = 43;
    p += 1 + packet.readUInt8(p);
    p += 2 + packet.readUInt16BE(p);
    p += 1 + packet.readUInt8(p);
    if (p + 2 + packet.readUInt16BE(p) !== end) return false;
    p += 2;
    let sni = false;
    while (p < end) {
      const type = packet.readUInt16BE(p);
      const length = packet.readUInt16BE(p + 2);
      p += 4;
      if (p + length > end || type === 0xfe0d || type === 0xffce) return false;
      if (type === 0) {
        if (sni || length < 5 || packet.readUInt16BE(p) !== length - 2 || packet[p + 2] !== 0
            || packet.readUInt16BE(p + 3) !== length - 5
            || !packet.subarray(p + 5, p + length).equals(Buffer.from(host, 'ascii'))) return false;
        sni = true;
      }
      p += length;
    }
    return sni;
  } catch { return false; }
}

export function serveProxy(provider: Provider, socketPath = PROXY_SOCKET) {
  const server = createServer(client => {
    client.on('error', () => client.destroy());
    client.setTimeout(5000, () => client.destroy());
    void (async () => {
      const request = await readUntil(client, 8192, data => data.includes('\r\n\r\n'));
      const end = request.indexOf('\r\n\r\n') + 4;
      const host = allowedAuthority(request.subarray(0, end).toString('latin1').split('\r\n')[0] ?? '', provider);
      if (!host || end !== request.length) {
        client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
        return;
      }
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      const hello = await readUntil(client, 24_576, data => data.length >= 5 && data.length >= 5 + data.readUInt16BE(3));
      if (!matchesClientHello(hello, host)) throw new Error('egress_tls_denied');
      const address = await providerAddress(host);
      if (client.destroyed) return;
      const upstream = createConnection({ host: address, port: 443 });
      client.once('close', () => upstream.destroy());
      upstream.once('close', () => client.destroy());
      upstream.on('error', () => upstream.destroy());
      upstream.setTimeout(60_000, () => upstream.destroy());
      client.setTimeout(60_000);
      upstream.once('connect', () => { upstream.write(hello); client.pipe(upstream).pipe(client); });
    })().catch(() => client.destroy());
  });
  server.maxConnections = 16;
  rmSync(socketPath, { force: true });
  return server.listen(socketPath, () => chmodSync(socketPath, 0o666));
}

export function bridge(socketPath = PROXY_SOCKET) {
  const server = createServer(client => {
    const upstream = createConnection(socketPath);
    client.on('error', () => client.destroy());
    upstream.on('error', () => upstream.destroy());
    client.once('close', () => upstream.destroy());
    upstream.once('close', () => client.destroy());
    client.pipe(upstream).pipe(client);
  });
  server.maxConnections = 16;
  return server.listen(BRIDGE_PORT, '127.0.0.1');
}
