import { test } from 'node:test';
import { registerPublicationCases } from './postgres-g5-publication.ts';

void test('PostgreSQL G5 publication reconciliation', t => registerPublicationCases(t, process.env.V2_PG_IT === '1', 'reconcile'));
