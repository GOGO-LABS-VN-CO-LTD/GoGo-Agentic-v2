import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { canonicalDigest } from '../../../src/contracts/digests.ts';

export const fixtureToken = 'fixture-installation-token';
export const fixtureBasic = Buffer.from('x-access-token:' + fixtureToken).toString('base64');
export const fixtureRepo = { id: 1476144936, full_name: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox' };

export function fixtureInstallation(now = Date.now()) {
  const key = generateKeyPairSync('ed25519');
  const claims = {
    purpose: 'g5-github-installation-token-v1', appId: 5992876, installationId: 187497840, repository: fixtureRepo,
    permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
    tokenDigest: createHash('sha256').update(fixtureToken).digest('hex'),
    mintedAt: new Date(now).toISOString(), expiresAt: new Date(now + 3_600_000).toISOString(),
  };
  return {
    claims,
    pin: key.publicKey.export({ type: 'spki', format: 'pem' }),
    bundle: (overrides: Partial<Omit<typeof claims, 'permissions'>> & { permissions?: Record<string, string> } = {}, token = fixtureToken) => {
      const signed = { ...claims, ...overrides };
      return JSON.stringify({ token, receipt: { claims: signed,
        signature: sign(null, Buffer.from(canonicalDigest(signed), 'ascii'), key.privateKey).toString('base64url') } }) + '\n';
    },
  };
}
