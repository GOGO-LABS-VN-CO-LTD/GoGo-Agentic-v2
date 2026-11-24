import { readFile } from 'node:fs/promises';
import { InventoryChallengeSchema } from './brain-inventory-pin.ts';
import { loadBrainFirstInventory } from './brain-inventory-verifier.ts';
import { postgresPool } from './postgres.ts';

async function main() {
  const [secret, artifact, signature, request] = process.argv.slice(2);
  if (!secret || !artifact || !signature || !request || process.argv.length !== 6) throw new Error('usage');
  const input = InventoryChallengeSchema.parse(JSON.parse(await readFile(request, 'utf8')));
  const pool = postgresPool((await readFile(secret, 'utf8')).trim(), 1);
  try {
    const proof = await loadBrainFirstInventory(pool, input, { artifact, signature });
    process.stdout.write(JSON.stringify(proof) + '\n');
  } finally {
    await pool.end();
  }
}

await main().catch(() => {
  // Driver/crypto errors can include deployment configuration. Only publish a generic failure.
  process.stderr.write('brain_inventory_verifier_failed\n');
  process.exitCode = 1;
});
