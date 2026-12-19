import { writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { GoalIngress } from '../../../src/temporal/ingress.ts';
import { CommandSchema } from '../../../src/persistence/commands.ts';

const submit = Object.getOwnPropertyDescriptor(GoalIngress.prototype, 'submit')?.value as GoalIngress['submit'] | undefined;
if (!submit) throw new Error('fixture_submit_unavailable');
GoalIngress.prototype.submit = async function (context, input) {
  const result = await submit.call(this, context, input);
  const command = CommandSchema.parse(input);
  if (command.kind === 'goal_control' && command.control.kind === process.env.G5_TEST_CLOSE_KIND) {
    await writeFile(process.env.G5_TEST_CLOSE_BARRIER!, command.control.kind, { mode: 0o600 });
    await delay(120_000);
  }
  return result;
};
