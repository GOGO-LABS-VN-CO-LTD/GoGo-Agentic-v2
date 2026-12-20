import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { Context } from '@temporalio/activity';
import { GoalOrder } from '../../../src/temporal/store.ts';
import './g5-admission-planning-preload.ts';

const args = process.argv.slice(process.argv[1]?.endsWith('/g5-pilot-cli.ts') ? 3 : 2);
assert.equal(args[0], 'await-claim');
assert.equal(args[5], 'close-unadmitted-poll');
const marker = process.env.G5_TEST_CLOSE_ADMISSION_MARKER;
assert.ok(marker);

GoalOrder.prototype.recoveryAdmit = async function () {
  await writeFile(marker, Context.current().info.activityId, { mode: 0o600 });
  // Leave the real activity pending before any admission DB work.
  return new Promise<never>(() => {});
};
