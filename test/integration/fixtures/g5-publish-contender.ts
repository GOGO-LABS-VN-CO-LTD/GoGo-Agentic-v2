import { existsSync, writeFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

// Park the real CLI or worker after preload so its cold start does not consume the remote deadline.
const gate = process.env.G5_TEST_CONTENDER_GATE!;
writeFileSync(gate + '.ready', '');
while (!existsSync(gate + '.go')) {
  if (existsSync(gate + '.stop')) throw new Error('fixture contender stopped');
  await delay(15);
}
