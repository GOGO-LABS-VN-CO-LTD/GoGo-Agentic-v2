import { ZodError } from 'zod';
import { deny, DomainDenial } from '../contracts/scope.ts';
import { Commands } from '../persistence/commands.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { gogoGoal, OwnerReview } from '../planning/review-ingress.ts';
import { GoalIngress, scopedGoalCli } from '../temporal/ingress.ts';
import { goalCliHost } from './goal-config.ts';

async function runGoal(argv: readonly string[], writeLine: (line: string) => void) {
  const binding = goalCliHost();
  if (typeof binding?.authenticate !== 'function' || typeof binding.pool?.connect !== 'function'
      || typeof binding.journal?.head !== 'function' || typeof binding.grant !== 'function'
      || !binding.deployment || !binding.client) return deny('goal_cli_host_unavailable');
  const principals = new PrincipalBroker(binding.pool, binding.journal, binding.deployment, async () => {
    const identity = await binding.authenticate();
    if (identity.channel !== 'cli') return deny('cli_session_required');
    return identity;
  });
  const policy = { gate: new PolicyGate(principals), grant: binding.grant };
  const commands = new Commands(principals.transactions, policy, binding.intake, binding.authority);
  const ingress = new GoalIngress(principals.transactions, commands, binding.client, principals.environmentId, policy);
  const reviews = new OwnerReview(principals.transactions, ingress, policy, binding.authority);

  await scopedGoalCli({
    async operatorCli(context, args, print) {
      const [verb] = args;
      if (verb === 'create' || verb === 'status') {
        if (args.length !== 2) return deny('invalid_goal_cli_command');
        await ingress.operatorCli(context, args, print);
      } else if ((verb === 'review' && args.length === 2) || (verb === 'approve' && args.length === 4)) {
        print(JSON.stringify(await gogoGoal(reviews, context, args)));
      } else {
        return deny('invalid_goal_cli_command');
      }
    },
  }, principals, undefined, argv, writeLine);
}

if (import.meta.main) {
  try {
    try {
      await runGoal(process.argv.slice(2), line => process.stdout.write(line + '\n'));
    } finally {
      await goalCliHost()?.close?.();
    }
  } catch (error) {
    const code = error instanceof DomainDenial || error instanceof PolicyDenied ? error.message
      : error instanceof ZodError || error instanceof SyntaxError ? 'invalid_goal_cli_command' : 'goal_cli_failed';
    process.stderr.write(JSON.stringify({ error: code, ...(error instanceof PolicyDenied && { decisionId: error.decisionId }) }) + '\n');
    process.exitCode = 1;
  }
}
