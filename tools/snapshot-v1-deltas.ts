import { mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { runCheck } from './inputs.ts';
import { historyPath, v1HistoryFromGit } from './v1-history.ts';

runCheck(() => {
  const [path, watermark] = process.argv.slice(2);
  if (!path || !watermark || process.argv.length !== 4) {
    throw new Error('Usage: npm run snapshot:v1-deltas -- <local-v1-clone> <watermark>');
  }
  const { history } = v1HistoryFromGit(resolve(path), watermark);
  const target = join(process.cwd(), 'docs', historyPath);
  const directory = mkdtempSync(join(dirname(target), '.v1-snapshot-'));
  try {
    const staged = join(directory, 'snapshot.json');
    writeFileSync(staged, `${JSON.stringify(history, null, 2)}\n`);
    renameSync(staged, target);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
  console.log(`Recorded V1 Git history through ${history.watermark}.`);
});
