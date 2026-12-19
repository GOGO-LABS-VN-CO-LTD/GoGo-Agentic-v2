import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { canonicalize, sha256 } from '../../src/contracts/digests.ts';
import type { ExecutionWrite } from '../../src/contracts/execution.ts';
import { digest, id } from '../../src/contracts/scope.ts';
import { SavedWorkManifestSchema } from '../../src/execution/internal/saved-work.ts';

const artifactFile = z.string().regex(/^[a-z0-9][a-z0-9.-]+$/u);
const artifactRef = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('bytes'), file: artifactFile }),
  z.strictObject({ kind: z.literal('saved-work'), file: artifactFile, path: z.string().min(1) }),
]);

const pinsSchema = z.strictObject({
  sourceSha: z.string().regex(/^[0-9a-f]{40}$/u),
  release: id,
  scenarioId: id,
  qualificationRunId: id,
  logicalRunId: id,
  scopeDigest: digest,
  phaseId: z.enum(['P06', 'P07']),
  environment: id,
  schemaVersion: z.literal(1),
  contractVersion: z.literal(1),
  fixtureProvenance: z.enum(['g5-builder-github-fixtures', 'g5-workspace-fixture']),
  evidenceClass: z.literal('synthetic'),
  inputArtifact: artifactRef,
  outputArtifact: artifactRef,
});

const evidenceSchema = pinsSchema.extend({ inputDigest: digest, outputDigest: digest });
export const PhaseEvidenceSchema = z.discriminatedUnion('phaseId', [
  evidenceSchema.extend({ phaseId: z.literal('P06'), savedManifestDigest: digest }),
  evidenceSchema.extend({ phaseId: z.literal('P07') }),
]);
type PhasePins = z.infer<typeof pinsSchema>;
type HandoffPins = Omit<PhasePins, 'phaseId' | 'inputArtifact' | 'outputArtifact'>;

function readArtifact(directory: string, ref: z.infer<typeof artifactRef>) {
  const bytes = readFileSync(join(directory, ref.file));
  if (ref.kind === 'bytes') return { bytes };
  const manifest = SavedWorkManifestSchema.parse(JSON.parse(bytes.toString('utf8')));
  const [file] = manifest.files;
  assert.ok(manifest.files.length === 1 && file?.path === ref.path && file.bytes !== null,
    'saved manifest must contain exactly the approved file');
  const payload = Buffer.from(file.bytes, 'base64');
  assert.equal(sha256(payload), file.digest, 'saved manifest file digest mismatch');
  return { bytes: payload, manifestDigest: sha256(bytes) };
}

export function assertPhaseEvidence(record: unknown, expected: PhasePins, artifacts: string) {
  const parsed = PhaseEvidenceSchema.parse(record);
  const { inputDigest, outputDigest, savedManifestDigest, ...observed } = { savedManifestDigest: undefined, ...parsed };
  assert.deepEqual(observed, expected, 'qualification evidence pins mismatch');
  assert.equal(sha256(readArtifact(artifacts, observed.inputArtifact).bytes), inputDigest, 'qualification input digest mismatch');
  const output = readArtifact(artifacts, observed.outputArtifact);
  assert.equal(output.manifestDigest, savedManifestDigest, 'qualification saved manifest digest mismatch');
  assert.equal(sha256(output.bytes), outputDigest, 'qualification output digest mismatch');
  return parsed;
}

export function phasePins(pins: HandoffPins, path: string): { P06: PhasePins; P07: PhasePins } {
  return {
    P06: { ...pins, phaseId: 'P06', inputArtifact: { kind: 'bytes', file: 'approved-input.json' },
      outputArtifact: { kind: 'saved-work', file: 'saved-manifest.json', path } },
    P07: { ...pins, phaseId: 'P07', inputArtifact: { kind: 'bytes', file: 'prepared-blob' },
      outputArtifact: { kind: 'bytes', file: 'prepared-commit' } },
  };
}

export function assertQualificationHandoff(directory: string, expected: ReturnType<typeof phasePins>) {
  function record(phase: 'P06' | 'P07') {
    const file = join(directory, phase.toLowerCase() + '.json');
    let json: string;
    try {
      json = readFileSync(file, 'utf8');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      assert.fail(`missing ${phase} qualification packet after publisher prepared its commit`);
    }
    return assertPhaseEvidence(JSON.parse(json), expected[phase], directory);
  }
  const saved = record('P06');
  const prepared = record('P07');
  assert.equal(saved.outputDigest, prepared.inputDigest, 'P06 saved output does not match P07 publication input');
  return { saved, prepared };
}

const handoffFiles = ['p06.json', 'p07.json', 'approved-input.json', 'saved-manifest.json', 'prepared-blob', 'prepared-commit'];

export function writeQualificationHandoff(directory: string, expected: ReturnType<typeof phasePins>, prepared: {
  root: string; commit: string; manifestFile: string; approved: ExecutionWrite; expectedBytes: Buffer;
}) {
  const { root, commit, manifestFile, approved, expectedBytes } = prepared;
  const git = (...args: string[]) => execFileSync('git', ['--no-replace-objects', '-C', root, ...args]);
  assert.equal(git('show', '-s', '--format=%P', commit).toString().trim(), approved.baseSha);
  assert.equal(git('diff-tree', '--no-commit-id', '--name-only', '-r', '-z', approved.baseSha, commit).toString(),
    approved.file + '\0');
  const blob = git('cat-file', 'blob', commit + ':' + approved.file);
  assert.deepEqual(blob, expectedBytes, 'prepared Git blob differs from approved proof bytes');
  copyFileSync(manifestFile, join(directory, 'saved-manifest.json'));
  const saved = readArtifact(directory, expected.P06.outputArtifact);
  assert.deepEqual(saved.bytes, expectedBytes, 'saved manifest differs from approved proof bytes');
  assert.ok(saved.manifestDigest, 'P06 output must reference the saved manifest');
  writeFileSync(join(directory, 'approved-input.json'), canonicalize(1, approved));
  writeFileSync(join(directory, 'prepared-blob'), blob);
  const commitBytes = git('cat-file', 'commit', commit);
  writeFileSync(join(directory, 'prepared-commit'), commitBytes);
  writeFileSync(join(directory, 'p06.json'), JSON.stringify({ ...expected.P06,
    inputDigest: sha256(readArtifact(directory, expected.P06.inputArtifact).bytes),
    outputDigest: sha256(saved.bytes), savedManifestDigest: saved.manifestDigest }));
  writeFileSync(join(directory, 'p07.json'), JSON.stringify({ ...expected.P07,
    inputDigest: sha256(blob), outputDigest: sha256(commitBytes) }));
}

export function assertQualificationDenials(directory: string, expected: ReturnType<typeof phasePins>) {
  const p06 = join(directory, 'p06.json');
  const p07 = join(directory, 'p07.json');
  const blob = join(directory, 'prepared-blob');
  const saved = PhaseEvidenceSchema.parse(JSON.parse(readFileSync(p06, 'utf8')));
  const prepared = PhaseEvidenceSchema.parse(JSON.parse(readFileSync(p07, 'utf8')));
  const original = readFileSync(blob);
  const changed = Buffer.from(original);
  changed[0] = changed[0]! ^ 1;
  const previous = { ...expected.P06, qualificationRunId: randomUUID() };
  const previousPacket = { ...saved, qualificationRunId: previous.qualificationRunId };
  assertPhaseEvidence(previousPacket, previous, directory);
  try {
    writeFileSync(p06, JSON.stringify(previousPacket));
    assert.throws(() => assertQualificationHandoff(directory, expected), /qualification evidence pins mismatch/u);
    writeFileSync(p06, JSON.stringify(saved));
    writeFileSync(blob, changed);
    assert.throws(() => assertQualificationHandoff(directory, expected), /qualification input digest mismatch/u);
    // Even a self-consistent P07 packet must match the independent P06 output.
    writeFileSync(p07, JSON.stringify({ ...prepared, inputDigest: sha256(changed) }));
    assert.throws(() => assertQualificationHandoff(directory, expected), /P06 saved output does not match P07 publication input/u);
  } finally {
    writeFileSync(p06, JSON.stringify(saved));
    writeFileSync(p07, JSON.stringify(prepared));
    writeFileSync(blob, original);
  }
}

// Keep the referenced files reopenable from CI TAP after the runner's temp directory is removed.
export function qualificationEvidenceFiles(directory: string) {
  return Object.fromEntries(handoffFiles.map(file => [file, readFileSync(join(directory, file)).toString('base64')]));
}
