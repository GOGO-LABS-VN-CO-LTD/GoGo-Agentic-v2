import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';

export const Role = z.enum(['supervisor', 'investigator', 'challenger', 'synthesis']);
export type Role = z.infer<typeof Role>;
export const CLI_ROUTES = {
  supervisor: { provider: 'codex', model: 'gpt-6.2-astra', family: 'gpt', ledger: 'codex_cli' },
  investigator: { provider: 'codex', model: 'gpt-6.2-sol', family: 'gpt', ledger: 'codex_cli' },
  challenger: { provider: 'claude', model: 'claude-fable-5-2', family: 'claude', ledger: 'claude_cli' },
  synthesis: { provider: 'codex', model: 'gpt-6.2-astra', family: 'gpt', ledger: 'codex_cli' },
} as const satisfies Record<Role, { provider: 'codex' | 'claude'; model: string; family: string; ledger: string }>;

export const openRouterSampling = z.strictObject({ temperature: z.number().optional() });
export interface OpenRouterRoute {
  readonly model: string;
  readonly sampling?: z.infer<typeof openRouterSampling>;
  readonly maxPrice: Readonly<{ prompt: number; completion: number; request: number; image: number }>;
}

export const ROUTES = {
  ...CLI_ROUTES,
  investigator: { provider: 'openrouter', model: 'openai/gpt-6.2-sol', family: 'gpt', ledger: 'api',
    maxPrice: { prompt: 5, completion: 30, request: 0, image: 0 } },
  synthesis: { provider: 'openrouter', model: 'openai/gpt-6.2-astra', family: 'gpt', ledger: 'api',
    maxPrice: { prompt: 8, completion: 40, request: 0, image: 0 } },
} as const satisfies Record<Role, typeof CLI_ROUTES[Role] | (OpenRouterRoute & {
  provider: 'openrouter'; family: string; ledger: 'api';
})>;

export type ReasoningProvider = typeof ROUTES[Role]['provider'];

export const LAUNCH_MS = 45_000;
export const MAX_PROMPT_BYTES = 24 * 1024;
export const OPENROUTER_MAX_COMPLETION_TOKENS = 4_096;
// Reserve one token per UTF-8 byte plus headroom for the provider's chat framing.
const openRouterPromptTokenCeiling = MAX_PROMPT_BYTES + 8 * 1024;
export { MAX_OUTPUT_BYTES } from '../launcher/pins.ts';

export function reasoningApiReserveMicros({ maxPrice }: OpenRouterRoute): number {
  // Token prices are USD per million tokens. The fixed request price is USD.
  return Math.ceil(openRouterPromptTokenCeiling * maxPrice.prompt
    + OPENROUTER_MAX_COMPLETION_TOKENS * maxPrice.completion + 1_000_000 * maxPrice.request);
}

export function cliArgs(role: Role): string[] {
  const route = CLI_ROUTES[role];
  if (route.provider === 'codex') return [
    'exec', '--json', '--ephemeral', '--skip-git-repo-check', '--ignore-user-config', '--ignore-rules',
    '--sandbox', 'read-only', '--config', 'approval_policy="never"', '--config', 'web_search="disabled"',
    '--model', route.model, '-',
  ];
  return ['-p', '--output-format', 'json', '--model', route.model, '--max-turns', '1',
    '--no-session-persistence', '--setting-sources', '', '--strict-mcp-config', '--mcp-config', '{"mcpServers":{}}',
    '--tools', '', '--disable-slash-commands'];
}

export function g5CodexArgs(prompt: string): string[] {
  if (!prompt.trim() || Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) throw new Error('invalid_g5_prompt');
  return [...cliArgs('investigator').slice(0, -1).map(arg => arg === 'read-only' ? 'workspace-write' : arg), '--', prompt];
}

// One registered provider destination per dedicated read-only launcher manifest.
// #43 also checks the exact registered manifest hash and the live capability grant.
export function launcherTool(provider: ReasoningProvider, window?: string) {
  const manifestId = `reasoning-launcher-${provider}`;
  const manifestVersion = (window === undefined || window === 'g5-pilot') ? 'launcher-v1' : 'launcher-v1:' + canonicalDigest(window);
  return { manifestId, manifestVersion, argumentSchemaVersion: 'reasoning-args-v1',
    capabilityId: manifestId, purpose: 'reasoning-launch', destination: provider };
}

// The digest shape is also the historical G5 plan's budgetLimitRef.
export const PilotBudgetWindowSchema = z.object({
  window_id: z.string(), starts_at: z.date(), ends_at: z.date(),
  max_calls: z.int(), openrouter_cap_micros: z.int(), lane: z.literal('g3'),
});

export function pilotBudgetDigest(window: z.infer<typeof PilotBudgetWindowSchema>, account: string, costCenter: string) {
  return canonicalDigest({
    window_id: window.window_id, starts_at: window.starts_at.toISOString(), ends_at: window.ends_at.toISOString(),
    max_calls: window.max_calls, openrouter_cap_micros: window.openrouter_cap_micros, lane: window.lane,
    reserve: reasoningApiReserveMicros(ROUTES.synthesis), account, costCenter,
  });
}
