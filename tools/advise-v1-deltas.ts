import { join, resolve } from 'node:path';
import { readDeltaRegister } from './check-parity.ts';
import { runCheck, v1Repository } from './inputs.ts';
import { compareV1HistoryWithGit, readV1Git, readV1History } from './v1-history.ts';

runCheck(() => {
  const [path] = process.argv.slice(2);
  if (!path || process.argv.length !== 3) throw new Error('Usage: npm run advise:v1-deltas -- <local-v1-clone>');
  const root = resolve(path);
  const docs = join(process.cwd(), 'docs');
  const { watermark } = readDeltaRegister(docs);
  const incoming = compareV1HistoryWithGit(root, readV1History(docs, watermark));
  if (!incoming.length) {
    console.log(`No V1 commits beyond the watermark ${watermark} on local origin/master.`);
    return;
  }
  console.log(`Register these V1 commits beyond ${watermark} on local origin/master:`);
  for (const commit of incoming) {
    console.log(readV1Git(root, 'log', '-1', '--format=%H %s', commit).trim()
      .replace(/(?<![\w/-])#\d+\b/g, (issue) => v1Repository + issue));
  }
});
