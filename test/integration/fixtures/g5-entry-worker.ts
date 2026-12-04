import { test } from 'node:test';
import { postgresPool } from '../../../src/persistence/postgres.ts';
import { g5EntryCase } from '../g5-entry.ts';
import type { G5EntryVariant } from '../g5-entry.ts';

export type G5EntryInput = { admin: string; app: string; control: string; variant: G5EntryVariant; doctor?: string;
  restore?: { recovery: string; verifier: string } };

process.once('message', ({ admin, app, control, variant, restore, doctor }: G5EntryInput) => {
  // Let Node finish draining queued IPC messages before closing the channel.
  setImmediate(() => process.disconnect?.());
  void test(variant, async t => {
    const database = postgresPool(admin, 1);
    const runtime = postgresPool(app, 2);
    const recovery = restore && postgresPool(restore.recovery, 1);
    const verifier = restore && postgresPool(restore.verifier, 1);
    try {
      await g5EntryCase(t, database, runtime, variant, app, admin, control,
        recovery && verifier ? { recovery, verifier } : undefined, doctor);
    } finally {
      await Promise.all([database.end(), runtime.end(), recovery?.end(), verifier?.end()]);
    }
  });
});
