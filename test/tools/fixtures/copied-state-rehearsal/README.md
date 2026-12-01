# Copied-state fixture provenance

The source is `GoGo-Agentic@0072f727f6265d308c0bf15241d637fa787469d3`, specifically `src/goal-journal.js` and `src/goal-approval.js`. The export uses two disposable Goals and their actual `GOAL_APPROVED` decisions. Fixture actors, repository, runtime and time are fixed. The review-only plan carries its fixture head SHA. The resolver receives an in-memory runtime with the historical source label `ssm`.

- `v1-snapshot.json` SHA-256 `9754e6812be6d73e2f9304ce7f9a9dd9a073b681c15c40a083791d47e40ba3de`
- `manifest.json` SHA-256 `cee30ce51dbdd46aed6183b73a1ec22c36c6ef56cedd90de1b67ac5d1ee1aea0`

The source mapping binds the recorded actor, revision, repository risk and runtime policy to the fixture tenant and scope. Base64 preserves the exact SQLite plan and manifest text bytes. `copied.json` is a separately authored destination fixture in reverse order. Its current actor, tenant, scope, revision, risk and policy are supplied as destination fields. Only the legacy approval digest is transported as a historical reference. The PostgreSQL suite inventories `v2.goals` through the app role and uses intake rows to retain duplicate occurrences. It reads revision, risk and policy from the plan selected by `v2.goal_heads` and reads copied approval metadata from a fixture table keyed by that plan. Admission comes from the same Goal head.

## Reproduce offline

Run from the V2 worktree with Node 22. Save the two scripts below as `export.mjs` and `make-manifest.mjs` in the extracted directory.

```sh
tmp=$(mktemp -d)
git -C ../GoGo-Agentic archive 0072f727f6265d308c0bf15241d637fa787469d3 src package.json | tar -xf - -C "$tmp"
node "$tmp/export.mjs" "$tmp/journal.sqlite" "$tmp/v1-snapshot.json"
node "$tmp/make-manifest.mjs" "$tmp/v1-snapshot.json" "$tmp/manifest.json"
shasum -a 256 "$tmp/v1-snapshot.json" "$tmp/manifest.json"
```

### export.mjs

```js
import { writeFileSync } from 'node:fs';
import { GoalJournal } from './src/goal-journal.js';
import { resolveExecutionManifest } from './src/goal-approval.js';

const NativeDate = Date;
globalThis.Date = class extends NativeDate {
  constructor(...args) { super(...(args.length ? args : ['2026-01-01T00:00:00.000Z'])); }
  static now() { return Date.parse('2026-01-01T00:00:00.000Z'); }
};

const runtime = { repos: { fixture: {
  github: 'fixture/rehearsal', path: '/fixture/rehearsal', role: 'backend-engineer',
  allowed_paths: ['src/'], checks: [['node', '--version']], risk: 'low',
} } };
const journal = new GoalJournal(process.argv[2], {
  resolveManifest: (plan, options) => resolveExecutionManifest({ plan, runtime, source: 'ssm', ...options }),
});
for (const [goalId, number, owner] of [['goal-a', 1, '12345'], ['goal-b', 2, '67890']]) {
  journal.createGoal({
    id: goalId + '-plan', goalId, revision: 1, issue: 'fixture/rehearsal#' + number,
    title: 'Kiểm tra bản sao', goal: 'Xác minh dữ liệu sau chuyển đổi',
    nodes: [{ id: 'review', kind: 'review', repository: 'fixture', title: 'Duyệt bản sao',
      summary: 'Đối chiếu kế hoạch', dependencies: [], acceptanceCriteria: ['Dữ liệu đầy đủ'],
      risk: 'low', review: { number, baseRef: 'develop', headSha: String(number).repeat(40) } }],
  }, { runtime });
  journal.approveGoal(goalId, owner, journal.approvalDigest(goalId));
  journal.assertApproved(goalId);
}
const rows = journal.db.prepare(`
  SELECT g.id, g.revision, g.plan, a.approval_digest, a.manifest, a.owner, a.at
  FROM goals g JOIN scope_approvals a ON a.goal_id=g.id ORDER BY g.id
`).all();
journal.close();
writeFileSync(process.argv[3], JSON.stringify(rows, null, 2) + '\n');
```

### make-manifest.mjs

```js
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const hash = value => createHash('sha256').update(value).digest('hex');
const fingerprint = value => hash(JSON.stringify(value));
const snapshot = readFileSync(process.argv[2]);
const v1Commit = '0072f727f6265d308c0bf15241d637fa787469d3';
const goals = JSON.parse(snapshot).map(row => {
  const legacyManifest = JSON.parse(row.manifest);
  return {
    goalId: row.id,
    historical: {
      version: 1, canonicalizationVersion: 1, runtimeDigestVersion: legacyManifest.runtimeDigestVersion ?? 1,
      legacyApprovalDigest: row.approval_digest, legacyActorId: row.owner, decidedAt: row.at,
      planBytesBase64: Buffer.from(row.plan).toString('base64'),
      manifestBytesBase64: Buffer.from(row.manifest).toString('base64'),
      findingHistory: [],
    },
    mapping: {
      version: 1, legacyApprovalDigest: row.approval_digest,
      actorDigest: fingerprint(row.owner), tenantDigest: fingerprint('fixture-tenant'),
      scopeDigest: fingerprint('fixture/rehearsal'), revisionDigest: fingerprint(row.revision),
      riskDigest: fingerprint(legacyManifest.repositories.fixture.risk),
      policyDigest: fingerprint(legacyManifest.runtimeContentDigest),
    },
  };
});
writeFileSync(process.argv[3], JSON.stringify({ v1Commit, snapshotSha256: hash(snapshot), goals }, null, 2) + '\n');
```
