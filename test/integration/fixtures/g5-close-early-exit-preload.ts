import { writeSync } from 'node:fs';

const args = process.argv.slice(process.argv[1]?.endsWith('/g5-pilot-cli.ts') ? 3 : 2);
const [verb, , , , , requestId] = args;
if (verb === 'close-preplan-goal') {
  writeSync(2, 'S509_PREMARKER\n');
  process.exit(71);
}
if (verb === 'await-claim' && requestId === 'close-unadmitted-poll') {
  writeSync(2, 'S509_PRERECOVERY\n');
  process.exit(72);
}
