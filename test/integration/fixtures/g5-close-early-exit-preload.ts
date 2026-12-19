import { writeSync } from 'node:fs';

const [, , , verb, , , , , requestId] = process.argv;
if (verb === 'close-preplan-goal') {
  writeSync(2, 'S509_PREMARKER\n');
  process.exit(71);
}
if (verb === 'await-claim' && requestId === 'close-unadmitted-poll') {
  writeSync(2, 'S509_PRERECOVERY\n');
  process.exit(72);
}
