import type { ClaimedTurn } from '../../../src/persistence/telegram-planning-turns.ts';

// The prompt each lane synthesis turn binds (tgp1b-intake-design.md §1): the adapter refuses any other before its CAS.
// A turn the lane built with the fixed test context binds 'Plan'; a turn prepared on the claimed path binds the prompt
// that path built from its exported evidence.
const prompts = new Map<string, string>();
export function bindClaimedPrompt(turn: Pick<ClaimedTurn, 'turnId'>, prompt: string) {
  const known = prompts.get(turn.turnId);
  if (known !== undefined && known !== prompt) throw new Error('claimed_prompt_rebound');
  prompts.set(turn.turnId, prompt);
}
export const claimedPromptOf = (turn: Pick<ClaimedTurn, 'turnId'>) => prompts.get(turn.turnId) ?? 'Plan';
