import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';

// Pool runners are macOS: the system openssl is LibreSSL, which signs with SHA-1 unless told otherwise, and Node
// refuses such a chain (`ca md too weak`, CI #135). Every fixture call that signs a certificate names the digest.
void test('#135 fixture certificates are signed with an explicit SHA-256 digest', () => {
  const directory = new URL('../integration/', import.meta.url);
  let signing = 0;
  for (const name of readdirSync(directory).filter(file => file.endsWith('.ts')).sort()) {
    const source = readFileSync(new URL(name, directory), 'utf8');
    for (const call of source.matchAll(/openssl\(\s*'(?:x509',\s*'-req|req',\s*'-x509)'[^)]*\)/g)) {
      signing++;
      assert.match(call[0], /'-sha256'/, `${name}: certificate signing without -sha256: ${call[0].slice(0, 80)}`);
    }
  }
  assert.ok(signing >= 4, 'the broker and BR-20 fixtures sign their CA and leaf certificates');
});

// LibreSSL also writes EC keys with explicit curve parameters unless told otherwise, and Node's OpenSSL 3 refuses
// the handshake (`Certificate public key has explicit ECC parameters`, CI #138 on a LibreSSL pool runner).
void test('#138 fixture EC keys are generated with a named curve', () => {
  const directory = new URL('../integration/', import.meta.url);
  let ec = 0;
  for (const name of readdirSync(directory).filter(file => file.endsWith('.ts')).sort()) {
    const source = readFileSync(new URL(name, directory), 'utf8');
    for (const call of source.matchAll(/openssl\([^)]*'-newkey',\s*'ec'[^)]*\)/g)) {
      ec++;
      assert.match(call[0], /'ec_param_enc:named_curve'/, `${name}: EC key without a named curve: ${call[0].slice(0, 80)}`);
    }
  }
  assert.ok(ec >= 2, 'the broker fixture generates EC CA and leaf keys');
});
