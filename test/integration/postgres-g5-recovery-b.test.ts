import { test } from 'node:test';
import { registerRecoveryB } from './postgres-g5-recovery.ts';

void test('PostgreSQL G5 recovery B', t => registerRecoveryB(t, process.env.V2_PG_IT === '1'));
