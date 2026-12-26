import type { OpenRouterRoute } from './routes.ts';

interface RequestOptions {
  messages: readonly { role: 'system' | 'user'; content: string }[];
  provider: string;
  maxPrice: OpenRouterRoute['maxPrice'];
  maxTokens: number;
  includeUsage?: boolean;
  // OpenRouter `session_id` (at most 256 characters): omitted when unset, so other callers' bodies are unchanged.
  sessionId?: string;
}

export function openRouterRequestBody(route: Pick<OpenRouterRoute, 'model' | 'sampling'>, options: RequestOptions) {
  const temperature = route.sampling?.temperature;
  return {
    model: route.model,
    max_tokens: options.maxTokens,
    stream: false,
    ...(options.includeUsage && { usage: { include: true } }),
    provider: {
      only: [options.provider], allow_fallbacks: false, require_parameters: true, max_price: options.maxPrice,
    },
    response_format: { type: 'json_object' },
    messages: options.messages,
    ...(temperature === undefined ? {} : { temperature }),
    ...(options.sessionId === undefined ? {} : { session_id: options.sessionId }),
  } as const;
}
