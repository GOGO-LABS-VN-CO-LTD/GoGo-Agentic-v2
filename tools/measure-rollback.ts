import { readFileSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { z } from 'zod';
import { nonblank, parseJson, runCheck, sha } from './inputs.ts';

const ceilingSeconds = 1_800;
const observedTime = z.iso.datetime({ precision: 3 });
const snapshotPair = z.strictObject({
  before_handover: nonblank,
  before_v1_restart: nonblank,
});
const observationSchema = z.strictObject({
  mode: z.enum(['normal', 'forced']),
  pinned_v1_sha: sha,
  v2_sha: sha,
  both_down_at: observedTime,
  v1_serving_alone_at: observedTime,
  serving_v1_sha: sha,
  evidence: z.strictObject({
    both_down: nonblank,
    v1_service: nonblank,
    v2_exclusion: nonblank,
    postgres_stopped: nonblank.optional(),
    temporal_stopped: nonblank.optional(),
  }),
  copied_state: z.strictObject({
    journal: snapshotPair,
    topic: snapshotPair,
    offset: snapshotPair,
  }),
});

runCheck(() => {
  const [path] = process.argv.slice(2);
  if (!path || process.argv.length !== 3) {
    throw new Error('Usage: node --import tsx tools/measure-rollback.ts <observation.json>');
  }
  const observation = parseJson(readFileSync(path, 'utf8'), 'Missing or invalid rollback evidence', observationSchema);
  if (observation.serving_v1_sha !== observation.pinned_v1_sha) {
    throw new Error('Missing rollback evidence: serving V1 SHA does not match the pinned V1 SHA');
  }
  const { evidence } = observation;
  if (observation.mode === 'forced' && (!evidence.postgres_stopped || !evidence.temporal_stopped)) {
    throw new Error('Missing rollback evidence: forced mode requires PostgreSQL and Temporal stop evidence');
  }
  const observationDir = dirname(path);
  for (const [name, reference] of Object.entries(evidence)) {
    if (reference === undefined) continue;
    const artifact = statSync(resolve(observationDir, reference), { throwIfNoEntry: false });
    if (!artifact?.isFile() || !artifact.size) {
      throw new Error(`Missing rollback evidence: ${name} requires a nonempty local artifact (${reference})`);
    }
  }
  const seenSnapshots = new Set<string>();
  for (const [name, pair] of Object.entries(observation.copied_state)) {
    const beforePath = resolve(observationDir, pair.before_handover);
    const restartPath = resolve(observationDir, pair.before_v1_restart);
    const before = statSync(beforePath, { bigint: true, throwIfNoEntry: false });
    const restart = statSync(restartPath, { bigint: true, throwIfNoEntry: false });
    if (!before?.isFile() || !restart?.isFile()) {
      throw new Error(`Missing rollback evidence: ${name} requires two local snapshot files`);
    }
    const beforeIdentity = `${before.dev}:${before.ino}`;
    const restartIdentity = `${restart.dev}:${restart.ino}`;
    if (beforeIdentity === restartIdentity) {
      throw new Error(`Invalid rollback evidence: ${name} snapshot references point to the same file`);
    }
    if (seenSnapshots.has(beforeIdentity) || seenSnapshots.has(restartIdentity)) {
      throw new Error(`Invalid rollback evidence: ${name} snapshot reference reuses a file from another pair`);
    }
    seenSnapshots.add(beforeIdentity);
    seenSnapshots.add(restartIdentity);
    if (!readFileSync(beforePath).equals(readFileSync(restartPath))) {
      throw new Error(`Invalid rollback evidence: ${name} snapshot bytes differ`);
    }
  }

  const elapsedMs = Date.parse(observation.v1_serving_alone_at) - Date.parse(observation.both_down_at);
  if (elapsedMs < 0) throw new Error('Invalid rollback evidence: V1 served before the both-down observation');
  const passed = elapsedMs <= ceilingSeconds * 1_000;
  console.log(JSON.stringify({
    ...observation,
    elapsed_seconds: elapsedMs / 1_000,
    ceiling_seconds: ceilingSeconds,
    measurement: passed ? 'PASS' : 'FAIL',
  }, null, 2));
  if (!passed) process.exitCode = 1;
});
