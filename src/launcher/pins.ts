export const NODE_BASE = 'node:22.22.2-alpine@sha256:8ea2348b068a9544dae7317b4f3aafcdc032df1647bb7d768a05a5cad1a7683f';
export const CODEX_CLI = '0.167.2';
export const CLAUDE_CLI = '2.1.328';

// Reserved by the versioned container entrypoint before it spawns a CLI.
export const PRE_TURN_AUTH_EXIT = 77;
export const PRE_TURN_AUTH_LABEL = 'gogo.v2.pre-turn-auth';
export const CUSTODY_CANARY_ENV = 'GOGO_V2_PILOT_CRITIC_MODE';
export const CUSTODY_CANARY_READY = 'g5-custody-canary-ready\n';
export const CUSTODY_CANARY_PROTOCOL = 'g5-custody-canary-v1\n';
export const CUSTODY_CANARY_MAX_MS = 300_000;
export const MAX_OUTPUT_BYTES = 256 * 1024;

// Colima presents G5's private, owner-only worktree as 502:1000 inside the guest.
export const G5_COLIMA_WORKTREE_USER = { uid: 502, gid: 1000 } as const;

export const PROVIDER_HOSTS = {
  codex: ['chatgpt.com', 'auth.openai.com', 'api.openai.com'],
  claude: ['api.anthropic.com'],
} as const;
export type Provider = keyof typeof PROVIDER_HOSTS;
