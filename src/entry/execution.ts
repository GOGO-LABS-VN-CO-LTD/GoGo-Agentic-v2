import { readFile } from 'node:fs/promises';
import { composeExecutionDeployment } from './execution-config.ts';
import { submitExecution } from '../execution/index.ts';

try {
  const source = process.argv.length === 3 ? await readFile(process.argv[2]!, 'utf8') : 'null';
  let request: unknown;
  try { request = JSON.parse(source); } catch { request = null; }
  await composeExecutionDeployment();
  const result = await submitExecution(request);
  process.stdout.write(JSON.stringify(result) + '\n');
  if (result.status !== 'published') process.exitCode = 1;
} catch {
  process.stdout.write(JSON.stringify({ status: 'blocked', reason: 'execution_entry_failed' }) + '\n');
  process.exitCode = 1;
}
