import { snapshotStoppedClaim } from './g5-pilot-attempt.ts';

const [manifestDirectory, inventoryRoot, artifactRoot] = process.argv.slice(2);
if (!manifestDirectory || !inventoryRoot || !artifactRoot) {
  throw new Error('Usage: g5-stopped-snapshot MANIFEST_DIRECTORY INVENTORY_ROOT ARTIFACT_ROOT');
}
process.stdout.write(JSON.stringify(await snapshotStoppedClaim(manifestDirectory, inventoryRoot, artifactRoot)) + '\n');
