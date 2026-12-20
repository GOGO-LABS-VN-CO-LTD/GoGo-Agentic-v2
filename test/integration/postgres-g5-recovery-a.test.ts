import { test } from 'node:test';
import { registerRecoveryA } from './postgres-g5-recovery.ts';

void test('PostgreSQL G5 recovery A', t => registerRecoveryA(t, process.env.V2_PG_IT === '1'));
