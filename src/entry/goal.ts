import { channel } from 'node:diagnostics_channel';
import { DatabaseError } from 'pg';
import { ZodError } from 'zod';
import { deny, DomainDenial } from '../contracts/scope.ts';
import { Commands } from '../persistence/commands.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { gogoGoal, OwnerReview } from '../planning/review-ingress.ts';
import { GoalIngress, scopedGoalCli } from '../temporal/ingress.ts';
import { loadGoalCliHost } from './goal-config.ts';
import type { GoalCliHost } from './goal-config.ts';

async function runGoal(binding: GoalCliHost, argv: readonly string[], writeLine: (line: string) => void) {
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
      if (verb === 'create' || verb === 'revise' || verb === 'status' || verb === 'checkpoint-read') {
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

const diagnostics = channel('gogo.goal.failure');

function report(phase: 'startup' | 'command' | 'close', error: unknown) {
  const verb = process.argv[2] === '--scope' ? process.argv[4] : undefined;
  const type = error instanceof DatabaseError ? 'DatabaseError' : error instanceof TypeError ? 'TypeError' : error instanceof DomainDenial ? 'DomainDenial'
    : error instanceof PolicyDenied ? 'PolicyDenied' : error instanceof ZodError ? 'ZodError'
    : error instanceof SyntaxError ? 'SyntaxError' : error instanceof Error ? 'Error' : 'unknown';
  const code = error instanceof DatabaseError ? error.code : undefined;
  const sqlstate = typeof code === 'string' && /^[0-9A-Z]{5}$/u.test(code) ? code : undefined;
  // Keep only a source location from a V8 frame, excluding the message and absolute paths.
  const stack = error instanceof Error ? error.stack?.slice((error.name + ': ' + error.message).length) : undefined;
  const frame = stack?.split('\n').filter(line => /^\s+at /u.test(line))
    .map(line => /\/(src\/(?:[\w-]+\/)*[\w-]+\.[cm]?[jt]s:\d+:\d+)\)?$/u.exec(line)?.[1]).find(Boolean);
  diagnostics.publish({ verb: verb && ['create', 'revise', 'status', 'checkpoint-read', 'review', 'approve'].includes(verb) ? verb : 'unknown',
    phase, type, frame: frame ?? null, ...(sqlstate && { sqlstate }) });
}

if (import.meta.main) {
  try {
    const binding = await loadGoalCliHost(report);
    let commandFailed = false;
    try {
      await runGoal(binding, process.argv.slice(2), line => process.stdout.write(line + '\n'));
    } catch (error) {
      commandFailed = true;
      report('command', error);
      throw error;
    } finally {
      try { await binding.close?.(); }
      catch (error) {
        report('close', error);
        if (!commandFailed) throw new Error('goal_cli_failed');
      }
    }
  } catch (error) {
    const code = error instanceof DomainDenial || error instanceof PolicyDenied ? error.message
      : error instanceof ZodError || error instanceof SyntaxError ? 'invalid_goal_cli_command' : 'goal_cli_failed';
    process.stderr.write(JSON.stringify({ error: code, ...(error instanceof PolicyDenied && { decisionId: error.decisionId }) }) + '\n');
    process.exitCode = 1;
  }
}
