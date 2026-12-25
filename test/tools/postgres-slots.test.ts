import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { integrationShards } from '../../tools/ci-shards.ts';
import { observeSuite } from '../../tools/trusted-admission/gate.ts';
import { requireObservation } from '../../tools/trusted-admission/verify.ts';
import { policySchema, protectedCaseLabel } from '../../tools/trusted-admission/contract.ts';

const root = new URL('../../', import.meta.url);
const { scripts } = JSON.parse(readFileSync(new URL('package.json', root), 'utf8')) as {
  scripts: Record<string, string>;
};

const authorityCases = {
  'a-entry': [
    '#415/A-01 dispatched pilot turns keep their slot',
    '#415/A-04 authenticated pre-start readback controls critic retirement',
    '#441/A-03 transition receipt writes require the pilot provision login',
    '#350/A-01 Telegram checkpoint baseline requires the pilot provision login',
    '#450/A-02 pre-plan close SQL requires the pilot control login',
    '#454/A-01 caller grant receipts require the pilot provision login',
    '#454/A-02 create predecessor migration preserves historical caller receipts',
  ],
  'b-publication': [
    '#415/A-03 publication requires a bound publisher',
    '#415/A-06 publication evidence requires the independent reader',
    '#443/A1 provisioning login cannot write verifier receipts',
    '#443/A1 signed verifier proof binds the receipt and conflicts preserve the original',
    '#443/A1 verifier ingest serializes with production revoke',
  ],
  'b-recovery': [
    '#415/A-02 Owner quarantine resolution requires trusted proof',
    '#415/A-05 abandon decision belongs to its Owner command',
  ],
  c: [
    '#354 feedback records both note types',
    '#354 feedback replay and rollback are atomic',
    '#354 feedback rejects stale and unbound reviews',
  ],
} as const;

const slotACases = [
  '#244 PG17 blank runtime commission and read-only doctor',
  '#270 Goal executable requires host binding and explicit scope',
  '#270 Goal release protects the compiled binding and reports private diagnostics',
  'PostgreSQL + pgvector admission entry',
  'PostgreSQL container builder receives 1 vCPU and 1 GiB',
  '#288 G5 publication via worker entry and Owner CLI: cancel-during-pull',
  '#288 G5 publication via worker entry and Owner CLI: pull',
  '#288 G5 publication via worker entry and Owner CLI: push',
  '#288 G5 publication via worker entry and Owner CLI: revoke-during-pull',
];
const telegramBindingCases = [
  '#351 G5 CLI Telegram binding and concurrent run conflict',
  '#351 G5 CLI Telegram binding and concurrent topic conflict',
];
const p08ReadbackCase = '#506 P08 independent readback binds the original publication receipt';
const qualificationCase = '#504 P06 saved work binds P07 publication input';
const delegationCases = [
  '#246/B1a enrolled envelope issues bound leaves; the builder-usage consumer enforces claim, lease, approval and Run',
  '#246/B1a reservations follow the pinned window and binding residual; renewals count against concurrency',
  '#246/B1a issuer key rotation, stale prepare, kill fence and revoke deny leaf reuse at the consumer',
  '#246/B3 v2 envelope issues one verification leaf per live claim; replay and concurrency return one receipt; v1 issues builder usage only',
  '#246/B3 wrong purpose pin, self-verifying builder, stale or killed epoch, closed prep window or revoked envelope issue no verification leaf',
  '#246/B3 delegated verification opens the publish guard only for the live leaf, exact Run and SHA; the Owner-signed path refuses it',
];
const publicationCases = [
  ...authorityCases['b-publication'],
  ...delegationCases,
  qualificationCase,
  '#288 G5 publication via worker entry and Owner CLI: cancel-before-pull',
  '#288 G5 publication via worker entry and Owner CLI: cancel-before-push',
  '#288 G5 publication via worker entry and Owner CLI: read-after-push',
  '#288 G5 publication via worker entry and Owner CLI: revoke-before-pull',
  '#288 G5 publication via worker entry and Owner CLI: revoke-before-push',
  '#288 G5 publication via worker entry and Owner CLI: two-workers',
];
const delegationReservationCase = '#246/B1a concurrent reservations share one receipt; claim writers and late issues do not deadlock or outlive the window';
const goalDriverCases = [
  '#246/B1b Goal driver activity reserves once after Duyệt and the Run press; replays stay awaiting_claim',
  '#246/B1b Goal driver activity reserves nothing for a stale approval or a revoked envelope',
];
// #575 F-06: the critique attestation matrix registers only under the reconcile group.
const critiqueCases = [
  '#575 critique attestation: a NULL ticket cannot read a Goal with an open ticket',
  '#575 critique attestation: Commands replays one approval and consume with the same command ID',
  '#575 critique attestation: worker commissioning refuses a previously enrolled verifier key',
  '#575 critique attestation: valid Telegram Duyệt consumes one verifier attestation',
  '#575 critique attestation: replay of the same receipt records once and consumes once',
  '#575 critique attestation: a rolled-back approval leaves the attestation unconsumed',
  '#575 critique attestation: wrong ticket or decision is refused',
  '#575 critique attestation: a changed plan is refused',
  '#575 critique attestation: a changed source row moves the evidence fence',
  '#575 critique attestation: a revoked citation grant moves the evidence fence',
  '#575 critique attestation: a changed verifier membership is refused',
  '#575 critique attestation: pin revoke, kill fence and expiry are refused',
  '#575 critique attestation: a non-independent verifier is not pinned or does not sign',
  '#575 critique attestation: a wrong purpose is never recorded',
  '#575 critique attestation: the verifier reads only an exact open ticket and never its tokens',
  '#575 critique attestation: the CLI decision path is unchanged and cannot consume',
  '#575 critique attestation: pin revoke and approval serialize on the pin row',
];
const reconciliationCases = [
  ...telegramBindingCases,
  ...critiqueCases,
  delegationReservationCase,
  ...goalDriverCases,
  '#289 G5 attempt cancellation via Owner CLI and worker entry: before_launch',
  '#289 G5 attempt cancellation via Owner CLI and worker entry: probe_lost',
  '#289 G5 attempt cancellation via Owner CLI and worker entry: publish_dispatched',
  '#289 G5 attempt cancellation via Owner CLI and worker entry: running',
  '#289 G5 attempt cancellation via Owner CLI and worker entry: stop_before_cancel',
  '#411 builder usage survives execution worker death before settlement',
  '#384 G5 lost PR acknowledgement reconciles the original attempt',
  p08ReadbackCase,
];
const diagnosticCase = '#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries';
const stoppedClaimReleaseCase = '#497 Owner releases a stopped claim after caller grant expiry';
const prePublishReleaseCase = '#499 Owner releases pre-publish denials with zero publication effects';
const d1RecoveryCase = '#538 G5 resumes the same run after pre-publish denial';
const sameDeploymentCase = '#545 G5 reissues expired caller grants without a deployment transition';
const legacyAbsenceCase = '#544 G5 resumes a pre-#503 denial with Owner proof';
const recoveryResumeCases = [
  diagnosticCase, stoppedClaimReleaseCase, prePublishReleaseCase, d1RecoveryCase, sameDeploymentCase, legacyAbsenceCase,
];
const recoveryCases = [
  ...authorityCases['b-recovery'],
  '#379 all three expired grants renew through SQL completion',
  '#379 Temporal authorization fence rejects renewal without writes',
  '#379 root revocation blocks export, claim and SQL completion',
  '#380 C07 successor preserves the run budget and late settlement',
  '#380 C21 overlapping windows and shared account reservations',
  '#382 G5 pre-lease resume after signed renewal and competing commands',
  '#384 G5 prepare without delivery recovers one successor',
  '#384 G5 lost push acknowledgement runs only the pending pull',
];
const telegramHostCases = [
  '#352 Telegram host lease and conflict stop',
  '#352 Telegram host gate fences dispatch and reply',
  '#352 Telegram host release pin, bot custody and log redaction',
];
const slotCCases = [
  ...telegramHostCases,
  '#365 production dispatch and planning: ready',
  '#365 production dispatch and planning: queued',
  '#365 production dispatch and planning: revoked',
  '#365 production dispatch and planning: fenced',
  '#372 G5 pilot launcher manifests bind each run to its G3 window',
  ...authorityCases.c,
];
const rootlessPublishPort = '#391 RootlessKit publishes PostgreSQL outside the client port range';

function readCases(command: string, admissionGuest = false) {
  const tap = execFileSync('sh', ['-ec', command], {
    cwd: root, encoding: 'utf8', timeout: 60_000,
    env: {
      ...process.env, NODE_TEST_CONTEXT: undefined,
      HOME: admissionGuest ? '/home/admission' : process.env.HOME,
      DOCKER_HOST: admissionGuest ? 'unix:///run/user/1000/docker.sock' : '',
    },
  });
  return [...tap.matchAll(/^((?: {4}){0,2})(ok|not ok) \d+ - (.+?)( # (?:SKIP|TODO)(?: .*)?)?$/gm)]
    .map(([, indent, outcome, name = '', directive]) => ({
      depth: indent?.length, name: name.replaceAll('\\#', '#'), passed: outcome === 'ok' && directive === undefined,
    }));
}

function listCases(script: string, admissionGuest = false) {
  // Keep the entry-point arguments and opt out of Docker. Node still reports
  // the original suite and the G5 boundary names when their bodies are skipped.
  assert.match(script, /^V2_PG_IT=1 /);
  return readCases(script.replace(/^V2_PG_IT=1 /, 'V2_PG_IT=0 '), admissionGuest);
}

void test('#480 CI matrix publishes the PostgreSQL admission shards', () => {
  const output = execFileSync(process.execPath, ['tools/ci-shards.ts'], {
    cwd: root, encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: '' },
  });
  const matrix = /^integration_matrix=(.+)$/m.exec(output)?.[1];
  assert.ok(matrix);
  const { include } = JSON.parse(matrix) as { include: { name: string; script: string; title: string; minimum: number }[] };
  const { roster } = policySchema.parse(JSON.parse(readFileSync(new URL('tools/trusted-admission/policy.json', root), 'utf8')));
  const expected = [['a-entry', 12], ['a', 205], ['b-publication', 18], ['b-publication-reconcile', 30], ['b-recovery', 10],
    ['b-recovery-resume', 6], ['c', 11]] as const;
  assert.deepEqual(include.filter(({ name }) => name.startsWith('integration-postgres-')).map(({ name }) => name),
    expected.map(([suffix]) => `integration-postgres-${suffix}`));
  for (const [suffix, minimum] of expected) {
    const slot = `integration-postgres-${suffix}`;
    const gate = roster.find(row => row.slot === slot);
    assert.ok(gate?.kind === 'tap');
    assert.deepEqual(include.filter(row => row.name === slot).map(row => [row.script, row.title, row.minimum]),
      [[gate.script, gate.title, minimum]]);
    assert.equal(gate.minimum, minimum);
    assert.ok(scripts[gate.script], gate.script);
  }
});

void test('#480 existing PostgreSQL package callers register only their assigned cases', () => {
  const a = listCases(scripts['test:it:a']!);
  const publication = listCases(scripts['test:it:b:publication']!);
  assert.deepEqual(a.filter(({ depth }) => depth === 0).map(({ name }) => name),
    ['PostgreSQL + pgvector persistence and restore']);
  assert.ok(!a.some(({ name }) => name === qualificationCase));
  assert.deepEqual(publication.filter(({ depth }) => depth === 4).map(({ name }) => name).sort(), [...publicationCases].sort());
});

void test('#409 package entries register each PostgreSQL case once in its assigned slot', () => {
  const a = scripts['test:it:a'] ?? assert.fail('missing PostgreSQL slot A script');
  const aEntry = scripts['test:it:a:entry'] ?? assert.fail('missing PostgreSQL slot A entry script');
  const reconcile = scripts['test:it:b:publication:reconcile'] ?? assert.fail('missing PostgreSQL publication reconciliation script');
  const publication = scripts['test:it:b:publication'] ?? assert.fail('missing PostgreSQL publication script');
  const recovery = scripts['test:it:b:recovery'] ?? assert.fail('missing PostgreSQL recovery script');
  const recoveryResume = scripts['test:it:b:recovery:resume'] ?? assert.fail('missing PostgreSQL recovery resume script');
  const legacyB = scripts['test:it:b'] ?? assert.fail('missing protected PostgreSQL B script');
  const c = scripts['test:it:c'] ?? assert.fail('missing PostgreSQL slot C script');
  const slotA = listCases(aEntry).filter(({ depth }) => depth === 0).map(({ name }) => name);
  const trusted = policySchema.parse(JSON.parse(readFileSync(new URL('tools/trusted-admission/policy.json', root), 'utf8')));

  const observedG5Cases = new Set<string>();

  for (const [suffix, script, title, minimum, expected] of [
    ['b:publication', publication, 'PostgreSQL G5 publication', 18, publicationCases],
    ['b:publication:reconcile', reconcile, 'PostgreSQL G5 publication reconciliation', 30, reconciliationCases],
    ['b:recovery', recovery, 'PostgreSQL G5 recovery', 10, recoveryCases],
    ['b:recovery:resume', recoveryResume, 'PostgreSQL G5 recovery resume', 6, recoveryResumeCases],
    ['c', c, 'PostgreSQL G5 ordered pilot admission', 11, slotCCases],
  ] as const) {
    const slot = `integration-postgres-${suffix.replaceAll(':', '-')}`;
    const observed = trusted.roster.find(gate => gate.slot === slot);
    const shard = integrationShards.find(({ name }) => name === slot);
    assert.ok(observed?.kind === 'tap' && shard?.kind === 'postgres');
    assert.deepEqual([shard.script, shard.title, shard.minimum], [`test:it:${suffix}`, title, minimum]);
    assert.deepEqual([observed.script, observed.title, observed.minimum], [shard.script, shard.title, shard.minimum]);

    // TAP emits the parent result after its direct children. Deeper results do not count.
    const cases = listCases(script);
    assert.deepEqual(cases.filter(({ depth }) => depth === 0).map(({ name }) => name), [title]);
    assert.equal(cases.at(-1)?.name, title);
    const names = cases.filter(({ depth }) => depth === 4).map(({ name }) => name);
    assert.equal(names.length, minimum);
    assert.deepEqual(names.sort(), [...expected].sort());
    for (const name of names) {
      assert.equal(observedG5Cases.has(name), false, name);
      observedG5Cases.add(name);
    }
  }

  assert.equal(observedG5Cases.size, 75);
  assert.ok(slotA.every(name => !observedG5Cases.has(name)));
  assert.ok(!slotA.includes(diagnosticCase));
  assert.deepEqual(slotA.sort(), [...slotACases].sort());

  // The previous protected B gate observes a single named parent with all 27 direct children.
  const legacyCases = listCases(legacyB);
  assert.deepEqual(legacyCases.filter(({ depth }) => depth === 0).map(({ name }) => name),
    ['PostgreSQL G5 cancellation and publication']);
  assert.deepEqual(legacyCases.filter(({ depth }) => depth === 4).map(({ name }) => name).sort(),
    // Split-only cases (#443, #504, #506, #246, #575) register only under a named publication group.
    [...reconciliationCases.filter(name => name !== p08ReadbackCase && name !== delegationReservationCase && !goalDriverCases.includes(name)
      && !critiqueCases.includes(name)),
      ...publicationCases.filter(name => !name.startsWith('#443/') && name !== qualificationCase && !delegationCases.includes(name)), ...recoveryCases].sort());
  const files = [aEntry, a, publication, reconcile, recovery, recoveryResume, c].map(script => script.split(' ').at(-1));
  const args = a.split(' ').slice(0, -1);
  assert.equal(scripts['test:it'], [...args, ...files].join(' '));
  const unitFiles = scripts.test?.split(' ') ?? [];
  for (const file of files) assert.equal(unitFiles.filter(entry => entry === file).length, 1);
  assert.ok(!unitFiles.includes('test/integration/postgres-g5.test.ts'));
});

void test('#420 F-02 PostgreSQL B recovery registers both #384 lease subtests under the pending-pull case', () => {
  const recovery = scripts['test:it:b:recovery'] ?? assert.fail('missing PostgreSQL recovery script');
  const entryPrefix = 'V2_PG_IT=1 node --import tsx ';
  assert.ok(recovery.startsWith(entryPrefix));
  const cases = readCases(entryPrefix + '--experimental-test-module-mocks ' +
    '--import ./test/fixtures/postgres-recovery-registration.ts ' + recovery.slice(entryPrefix.length));
  // TAP completes each parent after its children. The preceding direct result bounds this subtree.
  const parentName = '#384 G5 lost push acknowledgement runs only the pending pull';
  const parent = cases.findIndex(({ depth, name }) => depth === 4 && name === parentName);
  assert.ok(parent >= 0, parentName);
  assert.equal(cases[parent]?.passed, true);
  const preceding = cases.slice(0, parent).findLastIndex(({ depth }) => depth !== 8);
  assert.deepEqual(cases.slice(preceding + 1, parent), [
    { depth: 8, name: 'live lease keeps the pending pull on the original attempt', passed: true },
    { depth: 8, name: 'expired lease hands the pending pull to one successor', passed: true },
  ]);
});

function postgresAEntryRegistrationScript() {
  const script = scripts['test:it:a:entry'] ?? assert.fail('missing PostgreSQL slot A entry script');
  const prefix = 'V2_PG_IT=1 node --import tsx ';
  assert.ok(script.startsWith(prefix));
  return prefix + '--experimental-test-module-mocks --import ./test/fixtures/postgres-a-entry-registration.ts ' +
    script.slice(prefix.length);
}

void test('PostgreSQL A entry omits #391 from unit runs in both Linux lanes', () => {
  const script = postgresAEntryRegistrationScript();
  const hosted = listCases(script).filter(({ depth }) => depth === 0);
  const guest = listCases(script, true).filter(({ depth }) => depth === 0);
  assert.ok(!hosted.some(({ name }) => name === rootlessPublishPort));
  assert.ok(!guest.some(({ name }) => name === rootlessPublishPort));
  assert.deepEqual(guest, hosted);
});

void test('PostgreSQL A entry runs #391 once only in the opted-in Linux admission guest', () => {
  const script = postgresAEntryRegistrationScript().replace(' --test ', " --test --test-name-pattern='^#391 ' ");
  const rootlessCases = (admissionGuest: boolean) => readCases(script, admissionGuest)
    .filter(({ name }) => name === rootlessPublishPort);
  assert.deepEqual(rootlessCases(false), []);
  assert.deepEqual(rootlessCases(true), [{ depth: 0, name: rootlessPublishPort, passed: true }]);
});

void test('PostgreSQL A entry owns the twelve original direct cases through #383', () => {
  const names = [
    'D2b-2 ingress mTLS Unix socket and IPv4 OpenAPI',
    ...authorityCases['a-entry'],
    '#376 explicit request identity and legacy migration through Goal CLI',
    '#378 verifiable pilot run checkpoints through Goal CLI',
    '#381 pilot checkpoint keeps legacy turn refs through attempt migration',
    '#383 pilot checkpoint reads both reasoning generations',
  ];
  const registrations = integrationShards.filter(shard => shard.kind === 'postgres').flatMap(shard => {
    const entry = scripts[shard.script]?.split(' ').at(-1);
    assert.ok(entry);
    const source = readFileSync(new URL(entry, root), 'utf8');
    const cases = [...source.matchAll(/^  await t\.test\('([^']+)'/gm)].map(([, name]) => name);
    return cases.filter(name => names.includes(name ?? '')).map(name => [name, shard.name]);
  });
  assert.deepEqual(registrations, names.map(name => [name, 'integration-postgres-a-entry']));
});

void test('Trusted admission requires every authority case in exactly one PostgreSQL slot', () => {
  const policy = policySchema.parse(JSON.parse(readFileSync(new URL('tools/trusted-admission/policy.json', root), 'utf8')));
  // The publication slots share one registrar. Scan it once for duplicate
  // declarations and use the TAP assertions above to check slot ownership.
  const sources = new Map<string, string>();
  for (const shard of integrationShards.filter(shard => shard.kind === 'postgres')) {
    const file = scripts[shard.script]?.split(' ').at(-1);
    assert.ok(file);
    const entry = new URL(file, root);
    const source = readFileSync(entry, 'utf8');
    sources.set(entry.href, source);
    const registrar = source.match(/import \{ register(?:Publication|Recovery)Cases \} from '(\.\/[^']+)'/u)?.[1];
    if (registrar) {
      const url = new URL(registrar, entry);
      sources.set(url.href, readFileSync(url, 'utf8'));
    }
  }
  const registrations = [...sources.values()].flatMap(source =>
    [...source.matchAll(/await t\.test\('(#(?:(?:350|415|441|443|450|454)\/|354 feedback )[^']+)'/g)]
      .map(([, label]) => label));
  assert.deepEqual(registrations.sort(), Object.values(authorityCases).flat().sort());

  const requiredBySlot = {
    'a-entry': authorityCases['a-entry'],
    a: ['G4 #272 Telegram catalog replay with PostgreSQL'],
    'b-publication': [...authorityCases['b-publication'], qualificationCase],
    'b-publication-reconcile': [...telegramBindingCases, p08ReadbackCase],
    'b-recovery': authorityCases['b-recovery'],
    'b-recovery-resume': recoveryResumeCases,
    c: [...telegramHostCases, ...authorityCases.c],
  };
  // A's database-backed parent skips its children offline. Check those registrations
  // in source. The split B and C runners expose their registered children in TAP.
  const protectedCases = new Set<string>(Object.values(requiredBySlot).flat());
  const aRegistrations = (['a-entry', 'a'] as const).flatMap(suffix => {
    const entry = scripts[suffix === 'a-entry' ? 'test:it:a:entry' : 'test:it:a']?.split(' ').at(-1);
    assert.ok(entry);
    const source = readFileSync(new URL(entry, root), 'utf8');
    return [...source.matchAll(/await t\.test\('([^']+)'/g)]
      .map(([, name = '']) => name)
      .filter(name => protectedCases.has(name) || /^#(?:350|415|441|443|450|454)\//u.test(name))
      .map(name => [name, suffix]);
  });
  assert.deepEqual(aRegistrations, [
    ...authorityCases['a-entry'].map(name => [name, 'a-entry']),
    ...requiredBySlot.a.map(name => [name, 'a']),
  ]);
  assert.deepEqual(policy.roster.filter(gate => gate.kind === 'tap' && gate.slot.startsWith('integration-postgres-') && gate.requiredCases)
    .map(gate => gate.slot), Object.keys(requiredBySlot).map(slot => `integration-postgres-${slot}`));
  for (const [slot, cases] of Object.entries(requiredBySlot)) {
    const gate = policy.roster.find(entry => entry.slot === `integration-postgres-${slot}`);
    const shard = integrationShards.find(entry => entry.name === gate?.slot);
    assert.ok(gate?.kind === 'tap' && shard?.kind === 'postgres');
    assert.deepEqual(gate.requiredCases, cases);
    assert.deepEqual('requiredCases' in shard && shard.requiredCases, cases);
    assert.equal(gate.minimum, shard.minimum);
    const names = [...cases, ...Array.from({ length: gate.minimum - cases.length }, (_, i) => `other case ${i}`)];
    const tap = (labels: string[], skipped = 0) => [
      `# Subtest: ${gate.title}`,
      ...labels.map((label, index) => `    ok ${index + 1} - ${label}`),
      `    1..${labels.length}`, `ok 1 - ${gate.title}`, `# tests ${labels.length + 1}`,
      '# fail 0', `# skipped ${skipped}`, '# todo 0',
    ].join('\n');
    requireObservation(observeSuite(gate, tap(names)), gate);
    for (const label of cases) {
      assert.equal(protectedCaseLabel(gate.slot, label), label);
      const changed = (replacement: string) => names.map(name => name === label ? replacement : name);
      assert.throws(() => requireObservation(observeSuite(gate, tap(changed('extra passing case'))), gate), /Suite observation/u);
      const duplicate = [...names.slice(0, -1), label];
      if (names.at(-1) !== label) {
        assert.throws(() => requireObservation(observeSuite(gate, tap(duplicate)), gate), /Suite observation/u);
      }
      assert.throws(() => observeSuite(gate, tap(changed(label + ' # SKIP'), 1)), /skipped/u);
    }
  }
});

void test('#272 catalog poll cases run only in the workspace slot, with the replay suite retained in A', () => {
  const policy = policySchema.parse(JSON.parse(readFileSync(new URL('tools/trusted-admission/policy.json', root), 'utf8')));
  for (const [slot, registrations, minimum, requiredCases] of [
    ['integration-postgres-a', ['telegramCatalogReplayCases'], 205, ['G4 #272 Telegram catalog replay with PostgreSQL']],
    ['integration-g5-workspace', ['telegramCatalogPollCases'], 11, ['G4 #272 Telegram catalog poll and publication replay']],
  ] as const) {
    const shard = integrationShards.find(({ name }) => name === slot);
    const gate = policy.roster.find(row => row.slot === slot);
    assert.ok(shard && 'script' in shard && gate?.kind === 'tap');
    const entry = scripts[shard.script]?.split(' ').at(-1);
    assert.ok(entry);
    const source = readFileSync(new URL(entry, root), 'utf8');
    assert.deepEqual([...source.matchAll(/\b(telegramCatalog(?:Poll|Replay)Cases)\b/gu)].map(match => match[1]), registrations);
    assert.deepEqual([gate.script, gate.minimum, shard.minimum], [shard.script, minimum, minimum]);
    assert.deepEqual(gate.requiredCases, requiredCases);
    for (const label of requiredCases) assert.equal(protectedCaseLabel(slot, label), label);
    assert.deepEqual('requiredCases' in shard ? shard.requiredCases : undefined, requiredCases);
  }
  const source = readFileSync(new URL('test/integration/telegram-catalog-replay.ts', root), 'utf8');
  const [replay, poll] = source.split('export async function telegramCatalogPollCases(');
  assert.ok(replay && poll);
  assert.doesNotMatch(replay, /await t\.test\('telegramOnce/u);
  assert.deepEqual([...poll.matchAll(/await t\.test\('([^']+)'/gu)].map(match => match[1]), [
    'telegramOnce advances the full catalog batch for an Owner with only goal.read and goal_read',
    'telegramOnce shows a confirmed publisher receipt only in the current Goal attempt',
  ]);
  assert.deepEqual([...poll.matchAll(/await test\.test\('(F-\d+)/gu)].map(match => match[1]), ['F-04', 'F-05', 'F-06']);
});
