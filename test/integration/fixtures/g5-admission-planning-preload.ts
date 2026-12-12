import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { appendFile } from 'node:fs/promises';
import { join } from 'node:path';
import { mock } from 'node:test';
import { z } from 'zod';
import { EvidenceRefSchema } from '../../../src/contracts/scope.ts';
import { PilotBlocked } from '../../../src/entry/g5-pilot-dispatch-config.ts';
import { DockerLauncher } from '../../../src/launcher/docker.ts';
import type { PreparedLaunch } from '../../../src/launcher/docker.ts';
import { openRouterEndpoint } from '../../../src/reasoning/api-turn.ts';
import { pilotExecutionProbeIO, pilotPlanningHostIO } from '../../fixtures/g5-planning-host.ts';

const home = process.env.G5_TEST_ADMISSION_HOME;
const gate = process.env.G5_PILOT_GATE_FILE;
const modelTrace = process.env.G5_TEST_ADMISSION_MODEL_TRACE;
if (!home || !gate) throw new Error('missing_admission_fixture');
pilotPlanningHostIO(mock, gate, home, join(home, '.colima', 'g5rt', 'docker.sock'));
pilotExecutionProbeIO(mock, () => process.env.G5_DAEMON_ID);

const approvalId = process.env.G5_TEST_FIXED_APPROVAL_ID;
if (approvalId) {
  const fixed = z.uuid().parse(approvalId) as ReturnType<typeof crypto.randomUUID>;
  const randomUUID = crypto.randomUUID;
  // Fix the response command ID at its source. Keep production review, signing, and persistence.
  mock.method(crypto, 'randomUUID', () => {
    const stack = new Error().stack;
    return stack?.includes('at #submitResponse') && stack.includes('at #fields') ? fixed : randomUUID();
  });
  syncBuiltinESMExports();
}

if (process.env.G5_TEST_BLOCKED_CAUSE === '1') {
  // Diagnostic only: the CLI prints a refusal without its cause. Report each cause chain once on stderr.
  const reported = new WeakSet<object>();
  // Subclasses inherit this check, so test against the class the caller named.
  Object.defineProperty(PilotBlocked, Symbol.hasInstance, { value(this: { prototype: object }, value: unknown) {
    if (typeof value !== 'object' || value === null || !Object.prototype.isPrototypeOf.call(this.prototype, value)
      || !(value instanceof Error)) return false;
    if (!reported.has(value)) {
      reported.add(value);
      const chain: string[] = [];
      for (let cause: unknown = value.cause; cause instanceof Error && chain.length < 4; cause = cause.cause) {
        const code = 'code' in cause && typeof cause.code === 'string' ? ' code=' + cause.code : '';
        chain.push((cause.name + ': ' + cause.message).slice(0, 300) + code);
      }
      if (chain.length) process.stderr.write('fixture_blocked_cause ' + value.message + ' <- ' + chain.join(' <- ') + '\n');
    }
    return true;
  } });
}

// Exercise the production planner and critic up to their external I/O.
mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
  if (url !== openRouterEndpoint) throw new Error('unexpected_provider');
  if (modelTrace) await appendFile(modelTrace, 'planner\n');
  const { messages: [{ content }] } = z.object({ messages: z.tuple([z.object({ content: z.string() })]) })
    .parse(JSON.parse(z.string().parse(init.body)));
  const { draft } = z.object({ draft: z.json() }).parse(JSON.parse(content.slice(content.indexOf('\n') + 1)));
  return Response.json({ id: 'pilot-planner-receipt', model: 'openai/gpt-6.2-astra',
    usage: { prompt_tokens: 123, completion_tokens: 45, cost: 0.001 },
    choices: [{ message: { content: JSON.stringify(draft) } }] });
});
mock.method(DockerLauncher.prototype, 'reconcile', () => Promise.resolve([]));
mock.method(DockerLauncher.prototype, 'prepare', (turn: { request: string }, _role: string, _tree: string, prompt: string) => {
  const { review, evidence } = z.object({ review: z.array(z.object({ discipline: z.string() })),
    evidence: z.array(z.object({ ref: EvidenceRefSchema })) }).parse(JSON.parse(prompt));
  const result = { reviews: review.map(({ discipline }) =>
    ({ discipline, verdict: 'clear', citations: evidence.map(({ ref }) => ref), objections: [] })) };
  let started = false;
  return Promise.resolve({
    async start(fence, signal) {
      await fence.checkLease(signal);
      if (modelTrace) await appendFile(modelTrace, 'critic\n');
      started = true;
      const model = 'claude-fable-5-2';
      return { code: 0, model, stderr: '', output: JSON.stringify({ type: 'result', result: JSON.stringify(result),
        is_error: false, session_id: 'pilot-' + turn.request, modelUsage: { [model]: {} },
        usage: { input_tokens: 100, output_tokens: 54 } }) };
    },
    cleanup: () => Promise.resolve(true),
    didStart: () => started,
  } satisfies PreparedLaunch);
});

await import('../../../src/entry/g5-pilot-planning-services.ts');

if (process.env.G5_GITHUB_READ_TOKEN_FILE && process.env.G5_TEST_EFFECTS) await import('./g5-admission-readback.ts');
