import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { sha256 } from '../../src/contracts/digests.ts';
import { readOwnerApprovalKey } from '../../tools/g5-owner-approval.ts';
import { readPilotSecret } from '../../tools/g5-pilot.ts';
import { renderTemporalConfig } from '../../tools/g5-pilot-temporal.ts';

void test('Fable F-01 validates the configured fingerprint against the pinned Ed25519 public key', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'g5-owner-pin-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'owner-approval.spki');
  const key = generateKeyPairSync('ed25519').publicKey;
  const spki = key.export({ format: 'der', type: 'spki' });
  const differentKey = generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' });
  await writeFile(path, spki, { mode: 0o444 });
  assert.deepEqual((await readOwnerApprovalKey(sha256(spki), path)).export({ format: 'der', type: 'spki' }), spki);
  await assert.rejects(readOwnerApprovalKey(sha256(differentKey), path), { message: 'owner_approval_pin' });
  await assert.rejects(readOwnerApprovalKey(undefined, path), { message: 'owner_approval_pin' });
});

void test('G5 renders two Temporal datastore secrets into a private retryable config', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'g5-temporal-render-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const configFile = join(directory, 'production.yaml');
  const config = {
    configFile, serverDbHost: 'pg', serverDbPort: 5432, probeDbHost: '127.0.0.1', probeDbPort: 55432,
    frontendAddress: '127.0.0.1:7233',
    persistence: { version: '1.1', passwordFile: join(directory, 'persistence.password') },
    visibility: { version: '1.1', passwordFile: join(directory, 'visibility.password') },
  };
  await writeFile(config.persistence.passwordFile, 'fixture:persistence\n', { mode: 0o400 });
  await writeFile(config.visibility.passwordFile, 'fixture#visibility\n', { mode: 0o400 });

  await renderTemporalConfig(config, readPilotSecret);
  const store = (databaseName: string, password: string) => ({ sql: {
    pluginName: 'postgres12', databaseName, connectAddr: 'pg:5432', connectProtocol: 'tcp',
    user: databaseName, password, maxConns: 4, maxIdleConns: 2,
  } });
  const initial = await readFile(configFile, 'utf8');
  assert.partialDeepStrictEqual(parse(initial) as unknown, {
    persistence: { datastores: {
      primary: store('temporal_persistence', 'fixture:persistence'),
      visibility: store('temporal_visibility', 'fixture#visibility'),
    } },
  });
  const mode = await stat(configFile);
  assert.equal(mode.mode & 0o777, 0o600);
  await renderTemporalConfig(config, readPilotSecret);
  assert.equal((await stat(configFile)).ino, mode.ino);
});
