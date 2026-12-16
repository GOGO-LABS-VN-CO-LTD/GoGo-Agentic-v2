import { readFileSync } from 'node:fs';
import { requirePostgresACases } from './postgres-a-baseline.ts';

const [slot, log] = process.argv.slice(2);
if (!slot || !log) throw new Error('Expected the PostgreSQL slot and guest-like log');
const output = readFileSync(log, 'utf8');
// Guest TAP is prefixed by the harness. Only its host-side QEMU line can
// provide the elapsed time, and the harness must already have passed the slot.
const elapsed = [...output.matchAll(/^Admission QEMU: outcome=success qemuElapsedMs=(\d+) exitStatus=0 signal=null\r?$/gm)];
const ms = Number(elapsed[0]?.[1]);
if (elapsed.length !== 1 || !Number.isSafeInteger(ms) || ms > 648_000) {
  throw new Error(`${slot} expected one successful QEMU timing at or below 648000 ms (observed ${ms})`);
}
const prefix = `[${slot}] `;
const tap = output.split(/\r?\n/u).filter(line => line.startsWith(prefix))
  .map(line => line.slice(prefix.length)).join('\n');
requirePostgresACases(slot, tap, true);
console.log(`${slot} timing PASS qemuElapsedMs=${ms}`);
