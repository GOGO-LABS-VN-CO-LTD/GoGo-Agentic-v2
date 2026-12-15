import './execution-sqlite.ts';
import { readFile } from 'node:fs/promises';
import { composeExecutionDeployment } from './execution-config.ts';
import { executionEntryDiagnostic, type EntryFallback } from '../execution/adapter.ts';
import { submitExecution } from '../execution/index.ts';

let at: EntryFallback = 'request.read';
try {
  const source = process.argv.length === 3 ? await readFile(process.argv[2]!, 'utf8') : 'null';
  let request: unknown;
  try { request = JSON.parse(source); } catch { request = null; }
  at = 'deployment.compose';
  await composeExecutionDeployment();
  at = 'execution.submit';
  const result = await submitExecution(request);
  process.stdout.write(JSON.stringify(result) + '\n');
  if (result.status !== 'published') process.exitCode = 1;
} catch (error) {
  process.stderr.write(JSON.stringify(executionEntryDiagnostic(error, at)) + '\n');
  process.stdout.write(JSON.stringify({ status: 'blocked', reason: 'execution_entry_failed' }) + '\n');
  process.exitCode = 1;
}
