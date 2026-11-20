import type { OpenRouterRoute } from './routes.ts';

interface RequestOptions {
  messages: readonly { role: 'system' | 'user'; content: string }[];
  provider: string;
  maxPrice: { prompt: number; completion: number; request: number; image: number };
  maxTokens: number;
  includeUsage?: boolean;
}

export function openRouterRequestBody(route: OpenRouterRoute, options: RequestOptions) {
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
  } as const;
}
