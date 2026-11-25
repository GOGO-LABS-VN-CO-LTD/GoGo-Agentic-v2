import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { X509Certificate } from 'node:crypto';

export function br20TLS() {
  const dir = mkdtempSync(join(tmpdir(), 'temporal-br20-'));
  const openssl = (...args: string[]) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
  const load = (name: string) => ({ crt: readFileSync(join(dir, name + '.crt')), key: readFileSync(join(dir, name + '.key')) });
  function issue(name: string, extensions: string) {
    openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + name,
      '-keyout', name + '.key', '-out', name + '.csr');
    writeFileSync(join(dir, name + '.ext'), 'basicConstraints=critical,CA:FALSE\n' + extensions);
    openssl('x509', '-req', '-sha256', '-in', name + '.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
      '-CAcreateserial', '-days', '1', '-extfile', name + '.ext', '-out', name + '.crt');
    return load(name);
  }
  try {
    openssl('req', '-x509', '-sha256', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=BR-20 fixture CA',
      '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
      '-keyout', 'ca.key', '-out', 'ca.crt');
    const ca = readFileSync(join(dir, 'ca.crt'));
    const server = issue('localhost', 'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n');
    const client = (role: string) => issue(role, 'extendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:gogo:br20:' + role + '\n');
    const tls = (clientCertPair: ReturnType<typeof load>) => ({ serverRootCACertificate: ca, serverNameOverride: 'localhost', clientCertPair });
    const suite = client('suite');
    return {
      ca, server, system: client('system'), control: tls(client('control')), suite: tls(suite),
      suiteFingerprint: new X509Certificate(suite.crt).fingerprint256,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
