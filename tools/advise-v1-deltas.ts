import { join, resolve } from 'node:path';
import { readDeltaRegister } from './check-parity.ts';
import { git, runCheck, v1Repository } from './inputs.ts';

function firstParentRange(root: string, base: string, tip: string): string[] {
  const incomplete = `Incomplete first-parent V1 history from ${base} to ${tip}. Use a clone containing the full range.`;
  let output: string;
  try {
    output = git(root, 'rev-list', '--first-parent', '--exclude-first-parent-only', '--boundary', `${base}..${tip}`).trim();
  } catch (error) {
    throw new Error(incomplete, { cause: error });
  }
  if (base === tip) return [];
  const commits = output.split('\n');
  if (commits.pop() !== `-${base}`) throw new Error(incomplete);
  return commits.reverse();
}

runCheck(() => {
  const [path] = process.argv.slice(2);
  if (!path || process.argv.length !== 3) throw new Error('Usage: npm run advise:v1-deltas -- <local-v1-clone>');
  const root = resolve(path);
  const { watermark } = readDeltaRegister(join(process.cwd(), 'docs'));
  let master: string;
  try {
    master = git(root, 'show-ref', '--verify', '--hash', 'refs/remotes/origin/master').trim();
  } catch (error) {
    throw new Error('The V1 delta advisory requires a local origin/master reference in the supplied V1 clone.', { cause: error });
  }
  const incoming = firstParentRange(root, watermark, master);
  if (!incoming.length) {
    console.log(`No V1 commits beyond the watermark ${watermark} on local origin/master.`);
    return;
  }
  console.log(`Register these V1 commits beyond ${watermark} on local origin/master:`);
  for (const commit of incoming) {
    console.log(git(root, 'show', '-s', '--format=%H %s', commit).trim()
      .replace(/(?<![\w/-])#\d+\b/g, (issue) => v1Repository + issue));
  }
});
