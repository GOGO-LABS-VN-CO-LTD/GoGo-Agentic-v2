import assert from 'node:assert/strict';
import type { KeyCustodyProbe } from '../../src/entry/telegram-production-config.ts';

// I6d slice 1 (test qualification): the commissioned key holders and a probe that reports what the doctor would see on
// a correctly provisioned host. Real UIDs are a mini check (tgp1b-i6d-design.md slice 1).
export const keyCustodyTestConfig = Object.freeze({
  githubApp: { file: '/var/gogo/snapshot-reader/github-app.pem', uid: 501 },
  issuer: { file: '/var/gogo/issuer/issuer.pem', uid: 502 },
});
export const keyCustodyWorkerUid = 503;

type Fact = Exclude<Awaited<ReturnType<KeyCustodyProbe['stat']>>, 'denied' | undefined>;
export function heldKeyCustody(change: { uid?: number | undefined; stat?: (file: string, fact: Fact) => Fact | 'denied' | undefined;
  readable?: (file: string) => boolean } = {}): KeyCustodyProbe {
  const owners = new Map([[keyCustodyTestConfig.githubApp.file, keyCustodyTestConfig.githubApp.uid],
    [keyCustodyTestConfig.issuer.file, keyCustodyTestConfig.issuer.uid]]);
  return {
    uid: () => 'uid' in change ? change.uid : keyCustodyWorkerUid,
    stat: file => {
      const owner = owners.get(file);
      const fact: Fact | undefined = owner === undefined ? undefined : { uid: owner, mode: 0o100600, isFile: true, isSymbolicLink: false };
      return Promise.resolve(fact && change.stat ? change.stat(file, fact) : fact);
    },
    readable: file => Promise.resolve(change.readable?.(file) ?? false),
  };
}

// A host the doctor never checks with a deployment: any key custody probe call fails the test.
export const unusedKeyCustody: KeyCustodyProbe = {
  uid: () => assert.fail('key custody is a doctor check'),
  stat: () => assert.fail('key custody is a doctor check'),
  readable: () => assert.fail('key custody is a doctor check'),
};
