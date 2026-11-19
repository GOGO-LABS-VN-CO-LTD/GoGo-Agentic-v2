import { join } from 'node:path';
import { checkAc } from './check-ac.ts';
import { checkParity } from './check-parity.ts';
import { runCheck } from './inputs.ts';

runCheck(() => {
  const docs = join(process.cwd(), 'docs');
  checkAc(docs);
  checkParity(docs);
});
