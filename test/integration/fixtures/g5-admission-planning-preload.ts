import { join } from 'node:path';
import { mock } from 'node:test';
import { z } from 'zod';
import { EvidenceRefSchema } from '../../../src/contracts/scope.ts';
import { DockerLauncher } from '../../../src/launcher/docker.ts';
import type { PreparedLaunch } from '../../../src/launcher/docker.ts';
import { openRouterEndpoint } from '../../../src/reasoning/api-turn.ts';
import { pilotExecutionProbeIO, pilotPlanningHostIO } from '../../fixtures/g5-planning-host.ts';

const home = process.env.G5_TEST_ADMISSION_HOME;
const gate = process.env.G5_PILOT_GATE_FILE;
if (!home || !gate) throw new Error('missing_admission_fixture');
pilotPlanningHostIO(mock, gate, home, join(home, '.colima', 'g5rt', 'docker.sock'));
pilotExecutionProbeIO(mock, () => process.env.G5_DAEMON_ID);

// Exercise the production planner and critic up to their external I/O.
mock.method(globalThis, 'fetch', (url: string, init: RequestInit) => {
  if (url !== openRouterEndpoint) throw new Error('unexpected_provider');
  const { messages: [{ content }] } = z.object({ messages: z.tuple([z.object({ content: z.string() })]) })
    .parse(JSON.parse(z.string().parse(init.body)));
  const { draft } = z.object({ draft: z.json() }).parse(JSON.parse(content.slice(content.indexOf('\n') + 1)));
  return Promise.resolve(Response.json({ id: 'pilot-planner-receipt', model: 'openai/gpt-6.2-astra',
    usage: { prompt_tokens: 123, completion_tokens: 45, cost: 0.001 },
    choices: [{ message: { content: JSON.stringify(draft) } }] }));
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
