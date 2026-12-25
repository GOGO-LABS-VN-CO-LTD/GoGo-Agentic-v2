// #575: the pre-attestation Telegram evidence read, kept only as a test double so existing Telegram Duyệt fixtures
// that do not exercise the attestation still commit. Production wires `critiqueAttestationGate` and has no fallback.
import type { TelegramCritiqueGate } from '../../src/persistence/commands.ts';
import { readPlanCritiqueEvidence } from '../../src/planning/critique-ledger.ts';

export const inProcessTelegramCritique: TelegramCritiqueGate = {
  async consume(_sql, { context, plan, review, checks }) {
    await readPlanCritiqueEvidence(context, plan, review, checks);
  },
};
