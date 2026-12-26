import { z } from 'zod';

// A fake OpenRouter HTTP boundary for the claimed planning turn (tgp1b-3c-review Q3/Q6). The completion POST records the
// `session_id` it was sent and creates a generation; the Analytics lookup (management key) and the generation readback
// (read key) answer only from those records, so a recovered correlation is the one the production adapter sent.
export type FakeGeneration = { id: string; session_id: string | null; model: string; total_cost: number; billing_revision?: number; created_at: string;
  finish_reason: string | null; tokens_prompt: number; tokens_completion: number };
export function fakeOpenRouter(options: { status?: number; rejectedBody?: unknown; drop?: boolean } = {}) {
  const state = { dimensions: ['model', 'generation_id', 'session_id', 'api_key_id'], truncated: false, queryStatus: 200,
    rowKey: 'planner-key-hash', sessionOverride: undefined as string | undefined, ...options };
  const generations = new Map<string, FakeGeneration>();
  const sessions: (string | undefined)[] = [];
  const calls: string[] = [];
  const fetcher: typeof fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const auth = new Headers(init?.headers).get('authorization');
    calls.push(`${init?.method ?? 'GET'} ${url.pathname} ${auth}`);
    if (url.pathname === '/api/v1/chat/completions') {
      const body = z.object({ model: z.string(), session_id: z.string().optional() }).loose().parse(JSON.parse(typeof init?.body === 'string' ? init.body : '{}'));
      sessions.push(body.session_id);
      const id = `gen-fake-${generations.size + 1}`;
      generations.set(id, { id, session_id: body.session_id ?? null, model: body.model, total_cost: 0.0123,
        created_at: '2026-12-25T00:10:00.000Z', finish_reason: 'stop', tokens_prompt: 10, tokens_completion: 5 });
      if (state.drop) return Promise.reject(new TypeError('socket hang up'));
      if (state.status) return Promise.resolve(Response.json(state.rejectedBody ?? { error: { code: state.status } }, { status: state.status }));
      return Promise.resolve(Response.json({ id, model: body.model, choices: [{ message: { content: '{"candidate":{}}' } }],
        usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.0123 } }));
    }
    if (url.pathname.startsWith('/api/v1/analytics/')) {
      if (auth !== 'Bearer management-key') return Promise.resolve(new Response('{}', { status: 403 }));
      if (url.pathname.endsWith('/meta')) return Promise.resolve(Response.json({ data: { dimensions: state.dimensions.map(name => ({ name })) } }));
      if (state.queryStatus !== 200) return Promise.resolve(new Response('{}', { status: state.queryStatus }));
      const query = z.object({ filters: z.array(z.object({ field: z.string(), value: z.string() })) }).loose().parse(JSON.parse(typeof init?.body === 'string' ? init.body : '{}'));
      const session = query.filters.find(filter => filter.field === 'session_id')?.value;
      const key = query.filters.find(filter => filter.field === 'api_key_id')?.value;
      const rows = key !== 'planner-key-hash' ? [] : [...generations.values()].filter(g => g.session_id === session)
        .map(g => ({ generation_id: g.id, session_id: g.session_id, api_key_id: state.rowKey, request_count: '1' }));
      return Promise.resolve(Response.json({ data: { data: rows, metadata: { truncated: state.truncated, row_count: rows.length } } }));
    }
    if (url.pathname === '/api/v1/generation') {
      if (auth !== 'Bearer read-key') return Promise.resolve(new Response('{}', { status: 403 }));
      const found = generations.get(url.searchParams.get('id') ?? '');
      if (!found) return Promise.resolve(new Response('{}', { status: 404 }));
      return Promise.resolve(Response.json({ data: { ...found, session_id: state.sessionOverride ?? found.session_id } }));
    }
    return Promise.resolve(new Response('{}', { status: 404 }));
  };
  return { fetcher, generations, sessions, calls, state };
}

