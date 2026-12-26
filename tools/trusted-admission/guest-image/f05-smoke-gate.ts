import type { Policy } from '../contract.ts';

// #580 PR 1: the protected disconnected F-05 smoke that self-acceptance runs on the freshly built image, before and
// separately from the roster. It is not a roster slot: `integration-cognee` joins the roster with B1 (design PR 3).
// Every case must pass exactly once, so a skipped, renamed or missing case fails the smoke.
export const f05SmokeCases = [
  'F-05 smoke: the guest has no network route',
  'F-05 smoke: python3, openssl and docker compose run as admission',
  'F-05 smoke: the root-owned model cache named by models.json verifies and a missing cache fails',
  'F-05 smoke: the four F-05 images are local by pinned digest for linux/amd64',
  'F-05 smoke: both targets build offline with no cache and no pull',
  'F-05 smoke: per-run PKI and secrets generate as admission outside the checkout',
  'F-05 smoke: Compose config and create resolve every service offline in a unique project',
  'F-05 smoke: rootless UID mapping lets the collector write its log and the gate read PKI and models',
  'F-05 smoke: down removes the project containers, volumes and network',
] as const;

export const f05SmokeTitle = 'F-05 offline guest smoke';

export const f05SmokeGate: Extract<Policy['roster'][number], { kind: 'tap' }> = {
  slot: 'integration-f05-guest-smoke',
  kind: 'tap',
  script: 'test:f05:guest-smoke',
  title: f05SmokeTitle,
  minimum: f05SmokeCases.length,
  requiredCases: [...f05SmokeCases],
};
