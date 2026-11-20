import type { CliReceipt } from '../contracts/cli.ts';

type ApiRole = 'investigator' | 'synthesis';
export type ApiTurn = (role: ApiRole, prompt: string, signal: AbortSignal) => Promise<{
  receipt: CliReceipt; proposal: unknown; billedUsd?: number | undefined; overReserve?: boolean;
}>;
